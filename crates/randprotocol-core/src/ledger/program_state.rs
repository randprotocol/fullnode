//! RPL-2: program state, program vaults and the `Invoke` action
//! (`docs/superpowers/specs/2026-09-30-rpl2-program-state-design.md`).
//!
//! A `Call` is stateless: its outputs are data and nothing follows from them. An `Invoke` is a
//! call whose proof says the program accepts one **declared state transition** — the cells it
//! read and the values it read, the cells it writes, what the transaction's bundle burns into
//! the program's vault, and what the vault pays out or the program mints — and the ledger then
//! applies exactly that transition, provided every cell read still holds the value declared.
//!
//! Three things keep this small:
//!
//! - **State is public.** Cells and vault balances are plain maps in the ledger, committed in the
//!   state root. Nothing here touches the commitment tree except the payout notes, which the
//!   chain computes itself exactly as it computes a `TokenMint`'s note.
//! - **No circuit changes.** Value comes in through the bundle's existing public burn fields
//!   (`burn_r`, `burn_a`, `burn_asset`) and the call proof is an ordinary call proof, verified
//!   against a public segment the ledger builds from the transaction: the program's public input,
//!   the call binding, and the [`Transition::context`] words.
//! - **The proof never depends on ledger state.** The segment is built from what the transaction
//!   declares, so a proof verifies or fails on the transaction's bytes alone and the
//!   verified-proofs cache stays sound. What depends on state is the read check below, a
//!   comparison that always runs.
//!
//! The gate is the genesis `program_state` section. Without it every `Invoke` is refused before
//! anything else about it is looked at, `MintAuthority::Program` stays refused at registration,
//! and the chain is byte for byte what it was.

use super::tokens::{self, MintAuthority, TokenError};
use super::{Ledger, TxError};
use crate::confidential::ConfidentialExecutor;
use crate::crypto::{merkle_root, Hash};
use crate::notes::{word8_to_bytes, Envelope, ShieldedAddress, Word8, MAX_NOTE_VALUE};
use crate::program::ProgramId;
use crate::types::transaction::{Action, Transaction};
use crate::types::TX_BINDING_WORDS;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The most cells a transition may read, and the most it may write. The segment rule
/// ([`segment_fits`]) is the tighter bound for any program without a large public input.
pub const MAX_READS: usize = 8;
pub const MAX_WRITES: usize = 8;
/// The most notes a transition may create, pays and mints together.
pub const MAX_PAYOUTS: usize = 4;
/// Word 0 of the context. A program must refuse a version it was not written for.
pub const CONTEXT_VERSION: u32 = 1;
/// The fixed words before the cells: version, the four counts, `burn_r` (2), the inflow kind,
/// `burn_asset`, `burn_a` (2).
pub const CONTEXT_HEADER_WORDS: usize = 11;
/// Word 0 of the context of an [`Action::InvokeAt`] (issue #168, `docs/evm-block-context.md`):
/// version 1's content with the [`BLOCK_CONTEXT_WORDS`] block-context words between the header
/// and the cells.
pub const CONTEXT_VERSION_BLOCK: u32 = 2;
/// The block-context words of a version-2 context, at context words
/// `CONTEXT_HEADER_WORDS .. CONTEXT_HEADER_WORDS + BLOCK_CONTEXT_WORDS` (11..28) — before the
/// cells, so no offset depends on how many cells or payouts the transition has. Each `CTX_*`
/// constant below is an offset from the start of the context.
pub const BLOCK_CONTEXT_WORDS: usize = 17;
/// `ref_height`, the reference block's height: low word, then high (as `burn_r` is).
pub const CTX_REF_HEIGHT: usize = 11;
/// The reference block's time in **seconds** (`timestamp_ms / 1000`): low word, then high.
pub const CTX_TIMESTAMP: usize = 13;
/// The chain id (genesis `chain_id`): low word, then high.
pub const CTX_CHAIN_ID: usize = 15;
/// The gas price in force for the reference block's transactions, in RAND units per unit of
/// gas ([`BlockFacts::basefee`]): low word, then high.
pub const CTX_BASEFEE: usize = 17;
/// 1 when [`CTX_RANDOMNESS`] holds a beacon value, else 0: 1 on a chain whose genesis has a
/// `beacon` section (`ledger::beacon`), 0 on every other.
pub const CTX_HAS_RANDOMNESS: usize = 19;
/// Eight words (a `Word8`, as a cell value is) of beacon output for the reference block: the
/// beacon's 32 bytes after that block's reveal, as little-endian words (`notes::word8_from_bytes`).
/// All zero while [`CTX_HAS_RANDOMNESS`] is 0.
pub const CTX_RANDOMNESS: usize = 20;
/// The first word after the block context: where a version-2 context's cells start.
pub const CONTEXT_HEADER_WORDS_BLOCK: usize = CONTEXT_HEADER_WORDS + BLOCK_CONTEXT_WORDS;
/// The largest `cell_fee` a genesis may set: 1 000 RAND a cell.
pub const MAX_CELL_FEE: u64 = 1_000 * crate::types::UNITS_PER_RAND;

/// The `from` word of a note an `Invoke` pays out — `MINT_FROM`'s twin, one constant for every
/// program. Such a note has no sender, as a mint's has none; a fixed word keeps it apart from a
/// mint (`"rpl-mint"`), a bridge deposit and a faucet mint (both all-zero).
pub const PROGRAM_FROM: Word8 = [u32::from_le_bytes(*b"rpl2"), u32::from_le_bytes(*b"-pay"), 0, 0, 0, 0, 0, 0];

/// What `guest-sdk`'s panic handler writes to output slot 7 before it halts (circuits
/// `guest-sdk/src/lib.rs`): a panicking guest's run halts, so it proves, with this word in
/// [`PANIC_SLOT`]. An output slot is written at most once (the zkVM refuses a second write), so a
/// run that reaches the handler either publishes the sentinel there or has no proof at all.
pub const PANIC_SENTINEL: u32 = 0xdead_beef;
/// The output slot [`PANIC_SENTINEL`] is written to.
pub const PANIC_SLOT: usize = 7;

/// Whether a call proof's published outputs carry the panic sentinel (PST-1): the run that made
/// it reached `guest-sdk`'s panic handler, so the program refused what it was shown — the proof
/// says the run halted, not that the transition was accepted.
pub fn panicked(outputs: &[u32; 8]) -> bool {
    outputs[PANIC_SLOT] == PANIC_SENTINEL
}

const ZERO: Word8 = [0; 8];

/// One storage cell: an eight-word key and an eight-word value. An absent cell reads as eight
/// zeros, and writing eight zeros removes the cell, so "absent" has exactly one encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub key: Word8,
    pub value: Word8,
}

/// What the bundle's `burn_a` of `burn_asset` is to the program. `burn_r`, the RAND burn, is
/// always a vault deposit and needs no word here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Inflow {
    /// The bundle burns no token (`burn_a == 0`).
    None,
    /// The token goes into the program's vault.
    Deposit,
    /// The token is destroyed; it must be one whose mint authority is this program.
    Burn,
}

impl Inflow {
    /// The context word: 0, 1, 2.
    pub fn word(self) -> u32 {
        match self {
            Inflow::None => 0,
            Inflow::Deposit => 1,
            Inflow::Burn => 2,
        }
    }
}

/// One note the transition creates. `asset` and `amount` are what the program decides and sees;
/// the recipient, the blinding and the envelope are the caller's, bound by the call binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payout {
    pub asset: u32,
    pub amount: u64,
    pub recipient: ShieldedAddress,
    pub r: Word8,
    pub envelope: Envelope,
}

/// The state transition an `Invoke` declares and its call proof vouches for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    /// Cells read, with the values read. Keys strictly ascending.
    pub reads: Vec<Cell>,
    /// Cells written. Keys strictly ascending.
    pub writes: Vec<Cell>,
    pub inflow: Inflow,
    /// Notes paid out of the program's vault.
    pub pays: Vec<Payout>,
    /// Notes of new units of a token whose mint authority is this program.
    pub mints: Vec<Payout>,
}

impl Transition {
    /// Every note this transition creates, in the order the ledger appends them: pays, then mints.
    pub fn payouts(&self) -> impl Iterator<Item = &Payout> {
        self.pays.iter().chain(self.mints.iter())
    }

    pub fn context_words(&self) -> usize {
        CONTEXT_HEADER_WORDS + 16 * (self.reads.len() + self.writes.len()) + 3 * (self.pays.len() + self.mints.len())
    }

    /// [`Transition::context_words`] for a version-2 context ([`Transition::context_at`]).
    pub fn context_words_at(&self) -> usize {
        self.context_words() + BLOCK_CONTEXT_WORDS
    }

    /// The version-2 context (issue #168): [`Transition::context`] with word 0 =
    /// [`CONTEXT_VERSION_BLOCK`] and `block` — the reference block's words, which the ledger
    /// fills from its own ring ([`BlockFacts::context_words`]), never the transaction — between
    /// the header and the cells.
    pub fn context_at(&self, burn_r: u64, burn_asset: u32, burn_a: u64, block: &[u32; BLOCK_CONTEXT_WORDS]) -> Vec<u32> {
        let v1 = self.context(burn_r, burn_asset, burn_a);
        let mut w = Vec::with_capacity(self.context_words_at());
        w.push(CONTEXT_VERSION_BLOCK);
        w.extend_from_slice(&v1[1..CONTEXT_HEADER_WORDS]);
        w.extend_from_slice(block);
        w.extend_from_slice(&v1[CONTEXT_HEADER_WORDS..]);
        w
    }

    /// The words a program reads after the call binding (spec §5). The three burn fields are the
    /// transaction's bundle's; they are not part of the action, so they are passed in.
    pub fn context(&self, burn_r: u64, burn_asset: u32, burn_a: u64) -> Vec<u32> {
        let mut w = Vec::with_capacity(self.context_words());
        w.push(CONTEXT_VERSION);
        w.push(self.reads.len() as u32);
        w.push(self.writes.len() as u32);
        w.push(self.pays.len() as u32);
        w.push(self.mints.len() as u32);
        w.push(burn_r as u32);
        w.push((burn_r >> 32) as u32);
        w.push(self.inflow.word());
        w.push(burn_asset);
        w.push(burn_a as u32);
        w.push((burn_a >> 32) as u32);
        for c in self.reads.iter().chain(self.writes.iter()) {
            w.extend_from_slice(&c.key);
            w.extend_from_slice(&c.value);
        }
        for p in self.payouts() {
            w.push(p.asset);
            w.push(p.amount as u32);
            w.push((p.amount >> 32) as u32);
        }
        w
    }
}

/// What the chain defines about one closed block for a proof that names it as its reference
/// block (issue #168, `docs/evm-block-context.md`). The ledger keeps the last
/// `program_state.reference_block_window` of them ([`Ledger::block_facts`]), recorded at each
/// block's end beside its anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFacts {
    pub height: u64,
    /// The block header's `timestamp_ms`.
    pub timestamp_ms: u64,
    /// RAND units per unit of gas that the block's own calls were priced at: the ledger's live
    /// `gas_price` at the block's start, before the block-end controller moves it (the genesis
    /// `gas.gas_price` on a chain without `gas.dynamic`; 0 on a chain without a `gas` section).
    pub basefee: u64,
    /// The randomness beacon's value after this block's reveal (`ledger::beacon`): `None` on a
    /// chain without the genesis `beacon` section.
    pub randomness: Option<[u8; 32]>,
}

impl BlockFacts {
    /// The block's time in seconds, as the EVM's `TIMESTAMP` has it.
    pub fn timestamp_secs(&self) -> u64 {
        self.timestamp_ms / 1000
    }

    /// The [`BLOCK_CONTEXT_WORDS`] words a version-2 context carries for this block on chain
    /// `chain_id`, in the order of the `CTX_*` offsets. The randomness flag is 1 and its eight
    /// words the beacon's value when the block has one; all nine are zero otherwise.
    pub fn context_words(&self, chain_id: u64) -> [u32; BLOCK_CONTEXT_WORDS] {
        let mut w = [0u32; BLOCK_CONTEXT_WORDS];
        for (at, v) in [
            (CTX_REF_HEIGHT, self.height),
            (CTX_TIMESTAMP, self.timestamp_secs()),
            (CTX_CHAIN_ID, chain_id),
            (CTX_BASEFEE, self.basefee),
        ] {
            w[at - CONTEXT_HEADER_WORDS] = v as u32;
            w[at - CONTEXT_HEADER_WORDS + 1] = (v >> 32) as u32;
        }
        if let Some(r) = &self.randomness {
            w[CTX_HAS_RANDOMNESS - CONTEXT_HEADER_WORDS] = 1;
            let words = crate::notes::word8_from_bytes(r).expect("32 bytes are a Word8");
            w[CTX_RANDOMNESS - CONTEXT_HEADER_WORDS..][..8].copy_from_slice(&words);
        }
        w
    }
}

/// Rows of the zkVM's public table for a segment of `len` words: `max(len + 1, 128)` rounded up
/// to a power of two (`tables::public::public_log_height`). Core cannot name a zkvm function, so
/// this is a mirror, like [`crate::program::program_table_rows`]; `randprotocol-zkvm`'s executor
/// tests pin it to the real one.
pub fn public_table_rows(len: usize) -> u64 {
    (len as u64).saturating_add(1).max(1 << crate::program::MIN_PRIVATE_TABLE_LOG_HEIGHT).next_power_of_two()
}

/// The segment rule (spec §5): an invoke's segment, `public ‖ call_binding ‖ context`, must sit in
/// the same public table as a hardened call's `public ‖ call_binding` — so an `Invoke` needs no
/// verifier key a `Call` to the same program does not already need.
pub fn segment_fits(public_len: usize, context_len: usize) -> bool {
    let call = public_len.saturating_add(TX_BINDING_WORDS);
    public_table_rows(call.saturating_add(context_len)) == public_table_rows(call)
}

/// `public ‖ call_binding ‖ context`.
pub fn invoke_segment(public: &[u32], binding: &[u32; TX_BINDING_WORDS], context: &[u32]) -> Vec<u32> {
    [public, binding.as_slice(), context].concat()
}

/// The commitment of a note an `Invoke` pays out, computed identically by [`validate`] and
/// [`apply`] and rebuilt from the transaction by anyone: every input is public on the wire.
/// `time` is the bundle's.
pub fn payout_commitment(p: &Payout, time: u32, executor: &dyn ConfidentialExecutor) -> Word8 {
    executor.note_commitment(&p.recipient.pk, &PROGRAM_FROM, p.amount, p.asset, time, &p.r)
}

/// The genesis `program_state` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramStateConfig {
    /// RAND units added to an invoke's fee floor for each cell it creates.
    #[serde(default)]
    pub cell_fee: u64,
    /// PST-1: an `Invoke` whose call proof publishes [`PANIC_SENTINEL`] in output slot
    /// [`PANIC_SLOT`] is refused ([`ProgramStateError::ProgramPanicked`]) — a run that panicked
    /// halts and proves, so without this the chain applied any transition that made the program
    /// panic. A validity rule only when `true`; absent or `false` — chain 21 and every chain cut
    /// before the field — keeps the old rule (every node's pool refuses such an invoke anyway, as
    /// policy). Bound into the genesis hash only when `true`, so a file without it hashes as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refuse_panics: bool,
    /// Issue #168 (`docs/evm-block-context.md`): how many closed blocks an [`Action::InvokeAt`]
    /// may name as its reference block — the ledger keeps that many [`BlockFacts`] and fills the
    /// version-2 context from them. 0, the default — chain 21 and every chain cut before the
    /// field — is off: no facts are kept and every `InvokeAt` is refused
    /// ([`ProgramStateError::ReferenceBlockDisabled`]). When set it is inside the proof window's
    /// bounds and the chain bounds its block time (`Genesis::validate`). Written to the file and
    /// bound into the genesis hash only when nonzero, so a file without it hashes as before.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reference_block_window: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl ProgramStateConfig {
    pub fn check(&self) -> Result<(), String> {
        if self.cell_fee > MAX_CELL_FEE {
            return Err(format!("program_state.cell_fee {} exceeds {MAX_CELL_FEE}", self.cell_fee));
        }
        let w = self.reference_block_window;
        if w != 0 && !(super::MIN_PROOF_WINDOW_BLOCKS..=super::MAX_PROOF_WINDOW_BLOCKS).contains(&w) {
            return Err(format!(
                "program_state.reference_block_window {w} is outside {}..={} (0 or absent switches it off)",
                super::MIN_PROOF_WINDOW_BLOCKS,
                super::MAX_PROOF_WINDOW_BLOCKS
            ));
        }
        Ok(())
    }
}

/// Every program's cells and vault balances. Consensus state under the section: in the state
/// root ([`ProgramState::root`]) and persisted whole. `cell_fee` is the genesis parameter, and
/// the two RAND counters are audit state — derived, outside the root, like [`super::supply`]'s.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramState {
    pub cell_fee: u64,
    cells: BTreeMap<(ProgramId, Word8), Word8>,
    vaults: BTreeMap<(ProgramId, u32), u64>,
    /// Σ RAND ever deposited into a vault (a bundle's `burn_r` under an `Invoke`).
    pub rand_in: u64,
    /// Σ RAND ever paid out of a vault as a note.
    pub rand_out: u64,
}

impl ProgramState {
    pub fn from_config(c: &ProgramStateConfig) -> ProgramState {
        ProgramState { cell_fee: c.cell_fee, ..ProgramState::default() }
    }

    /// The cell's value; eight zeros if the program has never written it (or wrote zeros).
    pub fn cell(&self, program: &ProgramId, key: &Word8) -> Word8 {
        self.cells.get(&(*program, *key)).copied().unwrap_or(ZERO)
    }

    /// A page of `program`'s cells in key order, starting after `after`.
    pub fn cells_of(&self, program: &ProgramId, after: Option<&Word8>, limit: usize) -> Vec<Cell> {
        use std::ops::Bound;
        let start = match after {
            Some(k) => Bound::Excluded((*program, *k)),
            None => Bound::Included((*program, ZERO)),
        };
        self.cells
            .range((start, Bound::Unbounded))
            .take_while(|((p, _), _)| p == program)
            .take(limit)
            .map(|((_, key), value)| Cell { key: *key, value: *value })
            .collect()
    }

    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }

    pub fn vault(&self, program: &ProgramId, asset: u32) -> u64 {
        self.vaults.get(&(*program, asset)).copied().unwrap_or(0)
    }

    /// `program`'s vault, ascending by asset index. Asset 0 is RAND.
    pub fn vault_of(&self, program: &ProgramId) -> Vec<(u32, u64)> {
        self.vaults.range((*program, 0)..=(*program, u32::MAX)).map(|((_, asset), amount)| (*asset, *amount)).collect()
    }

    /// RAND the vaults hold: what went in less what came out.
    pub fn rand_held(&self) -> u64 {
        self.rand_in.saturating_sub(self.rand_out)
    }

    fn write(&mut self, program: &ProgramId, cell: &Cell) {
        if cell.value == ZERO {
            self.cells.remove(&(*program, cell.key));
        } else {
            self.cells.insert((*program, cell.key), cell.value);
        }
    }

    fn set_vault(&mut self, program: &ProgramId, asset: u32, amount: u64) {
        if amount == 0 {
            self.vaults.remove(&(*program, asset));
        } else {
            self.vaults.insert((*program, asset), amount);
        }
    }

    /// `blake3("rand-program-state-1", cells_root ‖ vaults_root)`, each a merkle root over its
    /// map's leaves in map order. Every leaf field is fixed-width.
    pub fn root(&self) -> Hash {
        let cells: Vec<Hash> = self
            .cells
            .iter()
            .map(|((program, key), value)| {
                let mut buf = Vec::with_capacity(96);
                buf.extend_from_slice(program.as_bytes());
                buf.extend_from_slice(&word8_to_bytes(key));
                buf.extend_from_slice(&word8_to_bytes(value));
                Hash::digest_domain(b"rand-program-cell-1", &buf)
            })
            .collect();
        let vaults: Vec<Hash> = self
            .vaults
            .iter()
            .map(|((program, asset), amount)| {
                let mut buf = Vec::with_capacity(44);
                buf.extend_from_slice(program.as_bytes());
                buf.extend_from_slice(&asset.to_be_bytes());
                buf.extend_from_slice(&amount.to_be_bytes());
                Hash::digest_domain(b"rand-program-vault-1", &buf)
            })
            .collect();
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(merkle_root(&cells).as_bytes());
        buf.extend_from_slice(merkle_root(&vaults).as_bytes());
        Hash::digest_domain(b"rand-program-state-1", &buf)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum ProgramStateError {
    #[error("program state is disabled on this chain")]
    Disabled,
    #[error("a transition reads at most {MAX_READS} cells, this one reads {0}")]
    TooManyReads(usize),
    #[error("a transition writes at most {MAX_WRITES} cells, this one writes {0}")]
    TooManyWrites(usize),
    #[error("a transition creates at most {MAX_PAYOUTS} notes, this one creates {0}")]
    TooManyPayouts(usize),
    #[error("cell keys must be strictly ascending")]
    UnorderedKeys,
    /// The segment rule (spec §5): the context does not fit the public table a call to this
    /// program is proved over.
    #[error("the transition's context is {context} words; with this program's {public} public words at most {max} fit")]
    ContextTooLong { context: usize, public: usize, max: usize },
    #[error("the bundle burns no token, so the inflow must be none")]
    InflowWithoutBurn,
    #[error("the bundle burns {amount} of asset {asset}, so the inflow must say deposit or burn")]
    InflowMissing { asset: u32, amount: u64 },
    #[error("asset {0} is not a token this program may mint or burn")]
    NotProgramToken(u32),
    #[error("a payout must not be zero")]
    ZeroPayout,
    #[error("a payout of {0} is not a note value")]
    PayoutTooLarge(u64),
    /// A cell read no longer holds the value the transition was proved against. Not a permanent
    /// verdict: it says the state moved, not that the transaction's bytes are wrong.
    #[error("cell {key} is no longer what this transition read")]
    StaleRead { key: String },
    #[error("the vault holds {have} of asset {asset} and the transition pays {want}")]
    VaultShort { asset: u32, have: u64, want: u64 },
    #[error("arithmetic overflow")]
    Overflow,
    /// PST-1: the call proof publishes the panic sentinel (`0xdeadbeef` in output 7): the
    /// program panicked on what it was shown, so the transition was not accepted.
    #[error("the program panicked: its call proof publishes the panic sentinel 0xdeadbeef in output 7, so the transition was refused, not accepted")]
    ProgramPanicked,
    /// Issue #168: an `InvokeAt` on a chain whose genesis sets no
    /// `program_state.reference_block_window`.
    #[error("block context is disabled on this chain: its genesis sets no program_state.reference_block_window")]
    ReferenceBlockDisabled,
    /// Issue #168: the reference block has left the window. The proof was made too long ago; it
    /// has to be made again against a recent block.
    #[error("reference block {ref_height} is too old: the oldest block this chain still serves context for is {oldest} (window {window})")]
    StaleReferenceBlock { ref_height: u64, oldest: u64, window: u64 },
    /// Issue #168: the reference block is not a closed block below the one this transaction
    /// would be in — it is the including block itself or one after it, or no block has closed.
    #[error("reference block {ref_height} is not closed yet: the newest block with context is {newest:?}")]
    FutureReferenceBlock { ref_height: u64, newest: Option<u64> },
}

/// What an action reaching this module that it does not own gets (see `tokens::NOT_TOKENS`).
const NOT_PROGRAM_STATE: TxError = TxError::UnsupportedAction("program state");

fn strictly_ascending(cells: &[Cell]) -> bool {
    cells.windows(2).all(|w| w[0].key < w[1].key)
}

fn key_hex(key: &Word8) -> String {
    word8_to_bytes(key).iter().map(|b| format!("{b:02x}")).collect()
}

/// The cells `writes` would create: written non-zero where nothing is stored. What the cell fee
/// is charged on.
pub fn created_cells(state: &ProgramState, program: &ProgramId, writes: &[Cell]) -> u64 {
    writes.iter().filter(|c| c.value != ZERO && state.cell(program, &c.key) == ZERO).count() as u64
}

/// The cell term of an invoke's fee floor, for the ledger's fee checks: `cell_fee` per cell
/// created. Zero for every other action and on a chain without the section.
pub fn cell_fee_of(ledger: &Ledger, action: &Action) -> u64 {
    match (ledger.program_state(), action.invoke()) {
        (Some(state), Some(i)) => state.cell_fee.saturating_mul(created_cells(state, i.program, &i.transition.writes)),
        _ => 0,
    }
}

/// The byte-level rules of a transition: everything decidable from the action and the bundle's
/// burn fields alone, in the order spec §6 lists them. No state is read.
fn check_shape(tx: &Transaction, transition: &Transition, kem: crate::pq_policy::KemGate) -> Result<(), TxError> {
    let t = transition;
    if t.reads.len() > MAX_READS {
        return Err(ProgramStateError::TooManyReads(t.reads.len()).into());
    }
    if t.writes.len() > MAX_WRITES {
        return Err(ProgramStateError::TooManyWrites(t.writes.len()).into());
    }
    let payouts = t.pays.len() + t.mints.len();
    if payouts > MAX_PAYOUTS {
        return Err(ProgramStateError::TooManyPayouts(payouts).into());
    }
    if !strictly_ascending(&t.reads) || !strictly_ascending(&t.writes) {
        return Err(ProgramStateError::UnorderedKeys.into());
    }
    let b = tx.bundle.as_ref().ok_or(TxError::MissingBundle)?;
    match (b.burn_a, t.inflow) {
        (0, Inflow::None) => {}
        (0, _) => return Err(ProgramStateError::InflowWithoutBurn.into()),
        (amount, Inflow::None) => {
            return Err(ProgramStateError::InflowMissing { asset: b.burn_asset, amount }.into())
        }
        _ => {}
    }
    for p in t.payouts() {
        if p.amount == 0 {
            return Err(ProgramStateError::ZeroPayout.into());
        }
        // A note at or above 2^63 is unspendable by construction (the bundle guest range-checks
        // every amount), whatever the token registry's own bound says.
        if p.amount >= MAX_NOTE_VALUE {
            return Err(ProgramStateError::PayoutTooLarge(p.amount).into());
        }
        tokens::check_recipient_under(&p.recipient, kem)?;
    }
    Ok(())
}

/// Whether `asset` is a token `program` may mint and burn.
fn program_token<'a>(
    registry: &'a tokens::TokenRegistry,
    program: &ProgramId,
    asset: u32,
) -> Result<&'a tokens::TokenInfo, TxError> {
    let info = registry.get(asset).ok_or(TokenError::UnknownToken(asset))?;
    match &info.authority {
        MintAuthority::Program(p) if p == program => Ok(info),
        _ => Err(ProgramStateError::NotProgramToken(asset).into()),
    }
}

/// The vault and supply moves a transition makes, decided once and used by both halves: what
/// each vault row ends at, and what each program token's supply moves by.
struct Moves {
    /// `(asset, balance after)`, one entry per asset the transition touches.
    vault: Vec<(u32, u64)>,
    /// A token burned through the bundle (`Inflow::Burn`).
    burned: Option<(u32, u64)>,
    /// `(asset, amount)` per mint, in order.
    minted: Vec<(u32, u64)>,
    rand_in: u64,
    rand_out: u64,
}

fn moves(ledger: &Ledger, tx: &Transaction, program: &ProgramId, t: &Transition) -> Result<Moves, TxError> {
    let state = ledger.program_state().ok_or(ProgramStateError::Disabled)?;
    let registry = ledger.tokens().ok_or(TokenError::Disabled)?;
    let b = tx.bundle.as_ref().ok_or(TxError::MissingBundle)?;
    // Each vault row the transition touches, read once and then moved in place.
    let mut vault: BTreeMap<u32, u64> = BTreeMap::new();
    let row = |vault: &mut BTreeMap<u32, u64>, asset: u32| -> u64 {
        *vault.entry(asset).or_insert_with(|| state.vault(program, asset))
    };
    // What comes in first: a transition may pay out of what it deposits.
    if b.burn_r != 0 {
        let next = row(&mut vault, 0).checked_add(b.burn_r).ok_or(ProgramStateError::Overflow)?;
        vault.insert(0, next);
    }
    let mut burned = None;
    match t.inflow {
        Inflow::None => {}
        Inflow::Deposit => {
            // A registered token, of any authority: a bridged token may sit in a vault (its
            // supply and its backings do not move). RAND never arrives here — a RAND `burn_a` is
            // refused by `check_burn_shape`.
            registry.get(b.burn_asset).ok_or(TokenError::UnknownToken(b.burn_asset))?;
            let next = row(&mut vault, b.burn_asset).checked_add(b.burn_a).ok_or(ProgramStateError::Overflow)?;
            vault.insert(b.burn_asset, next);
        }
        Inflow::Burn => {
            let info = program_token(registry, program, b.burn_asset)?;
            info.total_supply.checked_sub(b.burn_a).ok_or(TokenError::SupplyUnderflow)?;
            burned = Some((b.burn_asset, b.burn_a));
        }
    }
    let mut rand_out = 0u64;
    for p in &t.pays {
        if p.asset != 0 {
            registry.get(p.asset).ok_or(TokenError::UnknownToken(p.asset))?;
        }
        let have = row(&mut vault, p.asset);
        let next =
            have.checked_sub(p.amount).ok_or(ProgramStateError::VaultShort { asset: p.asset, have, want: p.amount })?;
        vault.insert(p.asset, next);
        if p.asset == 0 {
            rand_out = rand_out.checked_add(p.amount).ok_or(ProgramStateError::Overflow)?;
        }
    }
    // Mints, against the supply the burn above (if any) and the earlier mints leave.
    let mut supply: BTreeMap<u32, u64> = BTreeMap::new();
    let mut minted = Vec::with_capacity(t.mints.len());
    for p in &t.mints {
        let info = program_token(registry, program, p.asset)?;
        let before = *supply.entry(p.asset).or_insert_with(|| match burned {
            Some((asset, amount)) if asset == p.asset => info.total_supply - amount,
            _ => info.total_supply,
        });
        let after = registry.check_note_bound(before, p.amount)?;
        supply.insert(p.asset, after);
        minted.push((p.asset, p.amount));
    }
    Ok(Moves { vault: vault.into_iter().collect(), burned, minted, rand_in: b.burn_r, rand_out })
}

/// The two rules of an `Invoke` that read this ledger's moving state (spec §6, steps 7–8 and
/// the registry half of 4–5): the vault can pay and the supplies can move, and every cell read
/// still holds the value the transition declares. Map lookups and compares, no hash.
fn check_state(
    ledger: &Ledger,
    state: &ProgramState,
    tx: &Transaction,
    program: &ProgramId,
    t: &Transition,
) -> Result<(), TxError> {
    moves(ledger, tx, program, t)?;
    for c in &t.reads {
        if state.cell(program, &c.key) != c.value {
            return Err(ProgramStateError::StaleRead { key: key_hex(&c.key) }.into());
        }
    }
    Ok(())
}

/// Whether `tx`, an `Invoke` that [`validate`] accepted on an earlier state, can still apply on
/// `ledger`: exactly the state-dependent half of [`validate`] (the vault, the supplies, the cells
/// read), with the verdict [`validate`] would give. For a node's pool, which asks at every tip:
/// another transaction writing a cell this one read, or draining the vault it pays from, makes it
/// inapplicable for good unless the state comes back, and it must leave the pool rather than be
/// offered to every block. Nothing here costs a hash or a proof. `Ok` for every other action.
///
/// Issue #168: an `InvokeAt` whose reference block has left the window is inapplicable for good
/// the same way — its proof is over that block's facts — and is refused here first.
pub fn still_applies(ledger: &Ledger, tx: &Transaction) -> Result<(), TxError> {
    let Some(crate::types::InvokeParts { program, transition, ref_height, .. }) = tx.action.invoke() else {
        return Ok(());
    };
    let state = ledger.program_state().ok_or(ProgramStateError::Disabled)?;
    if let Some(h) = ref_height {
        ledger.block_facts_at(h)?;
    }
    // The counts first, as `check_shape` has them: this may run before `validate` has (a pool's
    // pre-screen), and an oversized transition must not buy a lookup per entry.
    if transition.reads.len() > MAX_READS {
        return Err(ProgramStateError::TooManyReads(transition.reads.len()).into());
    }
    let payouts = transition.pays.len() + transition.mints.len();
    if payouts > MAX_PAYOUTS {
        return Err(ProgramStateError::TooManyPayouts(payouts).into());
    }
    check_state(ledger, state, tx, program, transition)
}

/// The action step of admission for an `Invoke` (spec §6, steps 2–8). The call proof, its fee
/// and the bundle's proof are the common path's, after this.
///
/// Nothing is written: every refusal [`apply`] could make is made here.
pub(super) fn validate(
    ledger: &Ledger,
    tx: &Transaction,
    action: &Action,
    executor: &dyn ConfidentialExecutor,
    kem: crate::pq_policy::KemGate,
) -> Result<(), TxError> {
    let Some(crate::types::InvokeParts { program, transition, ref_height, .. }) = action.invoke() else {
        return Err(NOT_PROGRAM_STATE);
    };
    // The gate is absolute: on a chain without the section nothing about an invoke is looked at.
    let state = ledger.program_state().ok_or(ProgramStateError::Disabled)?;
    // Issue #168: the second gate, as absolute — without genesis
    // `program_state.reference_block_window` an `InvokeAt` is refused before its transition is
    // read — and then the reference block itself: a closed block this ledger still holds the
    // facts of. On the head's ledger (a pool) that is `h ≤ tip`; on a block's it is
    // `h < including` and `including − h ≤ window`.
    if let Some(h) = ref_height {
        ledger.block_facts_at(h)?;
    }
    check_shape(tx, transition, kem)?;
    // The program, and the segment rule against its public input's length.
    let record = ledger.program(program).ok_or(TxError::UnknownProgram(*program))?;
    let public = record.public_len as usize;
    let context = if ref_height.is_some() { transition.context_words_at() } else { transition.context_words() };
    if !segment_fits(public, context) {
        let max = (public_table_rows(public + TX_BINDING_WORDS) as usize - 1).saturating_sub(public + TX_BINDING_WORDS);
        return Err(ProgramStateError::ContextTooLong { context, public, max }.into());
    }
    // The vault and the supplies, then the reads: all map lookups.
    check_state(ledger, state, tx, program, transition)?;
    // Every note the transition creates is new: against the tree, the bundle's own four, and
    // each other. The hashes are the most expensive thing here, so they come last.
    let b = tx.bundle.as_ref().ok_or(TxError::MissingBundle)?;
    let mut seen: Vec<Word8> = Vec::with_capacity(MAX_PAYOUTS);
    for p in transition.payouts() {
        let cm = payout_commitment(p, b.time, executor);
        if ledger.has_commitment(&cm) || b.commitments.contains(&cm) || seen.contains(&cm) {
            return Err(TxError::CommitmentExists(cm));
        }
        seen.push(cm);
    }
    Ok(())
}

/// The apply step, in lockstep with [`validate`]: credit what came in, debit what is paid, move
/// the supplies, write the cells, append the notes — pays, then mints.
pub(super) fn apply(
    ledger: &mut Ledger,
    tx: &Transaction,
    action: &Action,
    executor: &dyn ConfidentialExecutor,
) -> Result<(), TxError> {
    let Some(crate::types::InvokeParts { program, transition, ref_height, .. }) = action.invoke() else {
        return Err(NOT_PROGRAM_STATE);
    };
    // The gate again, before any write (see `tokens::apply`).
    if ledger.program_state().is_none() {
        return Err(ProgramStateError::Disabled.into());
    }
    // And the reference block's (issue #168), for the same reason.
    if let Some(h) = ref_height {
        ledger.block_facts_at(h)?;
    }
    let m = moves(ledger, tx, program, transition)?;
    let time = tx.bundle.as_ref().ok_or(TxError::MissingBundle)?.time;
    {
        let registry = ledger.tokens_mut().ok_or(TokenError::Disabled)?;
        if let Some((asset, amount)) = m.burned {
            registry.sub_supply(asset, amount)?;
        }
        for (asset, amount) in &m.minted {
            registry.add_supply(*asset, *amount)?;
        }
    }
    {
        let state = ledger.program_state_mut().ok_or(ProgramStateError::Disabled)?;
        for (asset, amount) in &m.vault {
            state.set_vault(program, *asset, *amount);
        }
        state.rand_in = state.rand_in.checked_add(m.rand_in).ok_or(ProgramStateError::Overflow)?;
        state.rand_out = state.rand_out.checked_add(m.rand_out).ok_or(ProgramStateError::Overflow)?;
        for c in &transition.writes {
            state.write(program, c);
        }
    }
    for p in transition.payouts() {
        let cm = payout_commitment(p, time, executor);
        ledger.deposit(cm, executor)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::confidential::StubExecutor;
    use crate::crypto::Keypair;
    use crate::gas;
    use crate::ledger::tokens::TokenRegistry;
    use crate::ledger::{BlockError, ValidatorEntry};
    use crate::notes::{Bundle, KEM_EK_BYTES};
    use crate::program::program_id;

    const HC: Word8 = [11; 8];
    const CHAIN: u64 = 7;
    const REG_FEE: u64 = 1_000_000_000;
    const CELL_FEE: u64 = 10_000_000;
    /// Generous: covers the base, a call at any tier and a few cells.
    const FEE: u64 = 1_000_000_000;
    const WORDS: [u32; 4] = [0x13; 4];

    fn env() -> Envelope {
        Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] }
    }

    fn proposer() -> Keypair {
        Keypair::from_seed([1; 32]).unwrap()
    }

    fn recipient(n: u32) -> ShieldedAddress {
        ShieldedAddress { pk: [n; 8], kem_ek: vec![6; KEM_EK_BYTES] }
    }

    fn pid() -> ProgramId {
        program_id(0, &WORDS)
    }

    fn key(n: u32) -> Word8 {
        [n, 0, 0, 0, 0, 0, 0, 0]
    }

    fn cell(k: u32, v: u32) -> Cell {
        Cell { key: key(k), value: if v == 0 { ZERO } else { [v, 0, 0, 0, 0, 0, 0, 1] } }
    }

    fn pay(asset: u32, amount: u64, n: u32) -> Payout {
        Payout { asset, amount, recipient: recipient(n), r: [n + 100; 8], envelope: env() }
    }

    fn bundle(l: &Ledger, seed: u32, fee: u64, burn_r: u64, burn_asset: u32, burn_a: u64) -> Bundle {
        let mut b = Bundle {
            anchor: l.anchors().back().expect("the genesis anchor").1,
            nullifiers: crate::notes::pad4([[seed; 8], [seed + 1; 8]]),
            commitments: crate::notes::pad4([[seed + 2; 8], [seed + 3; 8]]),
            fee,
            burn_a,
            burn_r,
            burn_asset,
            time: l.height() as u32,
            envelopes: [env(), env(), env(), env()],
            proof: vec![],
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        let d = StubExecutor.bundle_digest(&b.digest_input());
        b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
        b
    }

    /// A ledger with `tokens`, optionally `program_state`, the test program deployed, token 1
    /// ("plain", a `Key` token) and — under the section — token 2 (the program's own).
    fn ledger_with(section: bool) -> Ledger {
        let k = proposer();
        let entry = ValidatorEntry {
            public_key: k.public_key().clone(),
            stake: 10,
            pending: Vec::new(),
            rewards: 0,
            payout: ShieldedAddress { pk: [1; 8], kem_ek: vec![2; 32] },
            nonce: 0,
            activation_epoch: 0,
        };
        let mut l = Ledger::new(CHAIN, HC, [(k.address(), entry)].into_iter().collect(), &StubExecutor);
        l.set_tokens(Some(TokenRegistry::new(REG_FEE)));
        if section {
            l.set_program_state(Some(ProgramState::from_config(&ProgramStateConfig { cell_fee: CELL_FEE, refuse_panics: false, reference_block_window: 0 })));
        }
        l.set_genesis_supply(1_000_000_000_000, 10);
        l.set_height(1);
        l.set_timestamp_ms(1_000_000);
        let deploy = Action::Deploy { base_pc: 0, words: WORDS.to_vec(), public: vec![] };
        let fee = gas::fee_floor(&deploy);
        let tx = StubExecutor::bound(Transaction::shielded(CHAIN, bundle(&l, 900, fee, 0, 0, 0), deploy));
        apply(&mut l, &tx).unwrap();
        let key_token = register(&l, MintAuthority::Key(Keypair::from_seed([21; 32]).unwrap().public_key().clone()), 910);
        apply(&mut l, &key_token).unwrap();
        if section {
            let own = register(&l, MintAuthority::Program(pid()), 920);
            apply(&mut l, &own).unwrap();
        }
        l
    }

    fn ledger() -> Ledger {
        ledger_with(true)
    }

    fn register(l: &Ledger, authority: MintAuthority, seed: u32) -> Transaction {
        StubExecutor::bound(Transaction::shielded(
            CHAIN,
            bundle(l, seed, gas::BUNDLE_BASE + REG_FEE, 0, 0, 0),
            Action::RegisterToken {
                name: "Test Coin".into(),
                symbol: "TST".into(),
                decimals: 6,
                authority,
                initial: None,
                salt: [seed as u8; 32],
                index: l.tokens().unwrap().next_index(),
            },
        ))
    }

    fn apply(l: &mut Ledger, tx: &Transaction) -> Result<Option<crate::ledger::CallReceiptData>, TxError> {
        l.apply_tx(tx, &proposer().address(), &StubExecutor)
    }

    fn empty() -> Transition {
        Transition { reads: vec![], writes: vec![], inflow: Inflow::None, pays: vec![], mints: vec![] }
    }

    /// An `Invoke` whose stub call proof is made over the segment the ledger will build, and
    /// whose bundle is bound — a wallet's order: the call proof first, then the bundle.
    fn invoke_with(l: &Ledger, seed: u32, fee: u64, burns: (u64, u32, u64), t: Transition) -> Transaction {
        let mut tx = Transaction::shielded(
            CHAIN,
            bundle(l, seed, fee, burns.0, burns.1, burns.2),
            Action::Invoke { program: pid(), proof: Vec::new(), input_envelope: None, transition: t },
        );
        reprove(l, &mut tx);
        tx
    }

    fn reprove(l: &Ledger, tx: &mut Transaction) {
        let record = l.program(&pid()).expect("deployed");
        let segment = l.invoke_segment(record, tx).expect("a segment").expect("an invoke with a bundle");
        let call = StubExecutor::make_proof_with_public(&pid(), 10, [9, 8, 7, 6, 5, 4, 3, 2], &segment);
        let Action::Invoke { proof, .. } = &mut tx.action else { panic!("an invoke") };
        *proof = call;
        StubExecutor::bind(tx);
    }

    fn invoke(l: &Ledger, seed: u32, burns: (u64, u32, u64), t: Transition) -> Transaction {
        invoke_with(l, seed, FEE, burns, t)
    }

    fn refusal(l: &Ledger, tx: &Transaction) -> TxError {
        l.validate(tx, &StubExecutor).expect_err("refused")
    }

    /// For `ledger::tests::apply_never_decodes_a_proof`: a ledger under the section, an `Invoke`
    /// (cell 1 created) that applies on it as the next block, and the key of its one validator.
    pub(crate) fn an_invoke_that_applies() -> (Ledger, Transaction, Keypair) {
        let l = ledger();
        let tx = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 5)], ..empty() });
        (l, tx, proposer())
    }

    fn ps(e: ProgramStateError) -> TxError {
        TxError::ProgramState(e)
    }

    /// An invoke like [`invoke`]'s whose stub call proof publishes `outputs`.
    fn invoke_publishing(l: &Ledger, seed: u32, t: Transition, outputs: [u32; 8]) -> Transaction {
        let mut tx = invoke(l, seed, (0, 0, 0), t);
        let record = l.program(&pid()).expect("deployed");
        let segment = l.invoke_segment(record, &tx).expect("a segment").expect("an invoke with a bundle");
        let Action::Invoke { proof, .. } = &mut tx.action else { panic!("an invoke") };
        *proof = StubExecutor::make_proof_with_public(&pid(), 10, outputs, &segment);
        StubExecutor::bind(&mut tx);
        tx
    }

    /// PST-1: under genesis `program_state.refuse_panics` an invoke whose call proof publishes the
    /// panic sentinel in output 7 is refused at validate and at apply, and writes nothing; a normal
    /// exit (any other output 7, zero included) applies. Without the rule — chain 21 — the same
    /// panicked invoke applies exactly as before.
    #[test]
    fn a_panicked_invoke_is_refused_under_refuse_panics_and_applies_as_before_without_it() {
        let t = || Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 5)], ..empty() };
        let panicked_out = [9, 8, 7, 6, 5, 4, 3, PANIC_SENTINEL];
        assert!(panicked(&panicked_out) && !panicked(&[0; 8]) && !panicked(&[PANIC_SENTINEL, 0, 0, 0, 0, 0, 0, 0]));

        // Chain 21's rule: the flag is off, and the panicked proof's transition is applied.
        let mut old = ledger();
        assert!(!old.refuse_panicked_invokes());
        let tx = invoke_publishing(&old, 30, t(), panicked_out);
        assert_eq!(old.validate(&tx, &StubExecutor), Ok(()), "chain 21 accepts it, unchanged");
        apply(&mut old, &tx).unwrap();
        assert_eq!(old.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 5).value);

        // The gated rule.
        let mut l = ledger();
        l.set_refuse_panicked_invokes(true);
        let tx = invoke_publishing(&l, 30, t(), panicked_out);
        assert_eq!(refusal(&l, &tx), ps(ProgramStateError::ProgramPanicked));
        let before = l.clone();
        assert_eq!(apply(&mut l, &tx), Err(ps(ProgramStateError::ProgramPanicked)));
        assert!(l == before, "nothing written");
        assert_eq!(l.program_state().unwrap().cell(&pid(), &key(1)), [0; 8]);
        // A normal exit applies under the rule, output 7 zero or anything but the sentinel.
        for (seed, out7) in [(31, 0u32), (32, PANIC_SENTINEL - 1)] {
            let mut l2 = l.clone();
            let ok = invoke_publishing(&l2, seed, t(), [9, 8, 7, 6, 5, 4, 3, out7]);
            assert_eq!(l2.validate(&ok, &StubExecutor), Ok(()), "output 7 = {out7:#x}");
            apply(&mut l2, &ok).unwrap();
            assert_eq!(l2.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 5).value);
        }
        // A plain `Call`'s outputs are data, never judged: the rule names invokes only.
    }

    #[test]
    fn without_the_section_an_invoke_is_refused_before_anything_else() {
        let l = ledger_with(false);
        // Malformed in every way the module checks — and the gate is still what it hears.
        let t = Transition { reads: vec![cell(2, 0), cell(1, 0)], ..empty() };
        let mut tx = Transaction::shielded(
            CHAIN,
            bundle(&l, 1, FEE, 0, 0, 0),
            Action::Invoke { program: Hash([9; 32]), proof: vec![1], input_envelope: None, transition: t },
        );
        StubExecutor::bind(&mut tx);
        assert_eq!(refusal(&l, &tx), ps(ProgramStateError::Disabled));
        // And a token cannot name a program as its authority there.
        assert_eq!(
            refusal(&l, &register(&l, MintAuthority::Program(pid()), 930)),
            TxError::Token(TokenError::AuthorityNotAllowed)
        );
        assert!(l.program_state().is_none());
    }

    /// The hardening fork, monorepo #100 item 3. From the height on a `RegisterToken` naming a
    /// program as its mint authority needs that program deployed (`UnknownProgram` otherwise);
    /// below the height, and with no activation, any program id is taken as before.
    #[test]
    fn from_the_hardening_height_a_program_token_needs_its_program_deployed() {
        let l = ledger();
        let ghost = Hash([0x77; 32]);
        assert!(l.program(&ghost).is_none() && l.program(&pid()).is_some());
        let unknown = register(&l, MintAuthority::Program(ghost), 950);
        let known = register(&l, MintAuthority::Program(pid()), 951);
        assert_eq!(l.validate(&unknown, &StubExecutor), Ok(()), "no activation: as before");
        let mut on = l.clone();
        on.set_hardening_from(Some(l.height() + 1));
        assert_eq!(on.validate(&unknown, &StubExecutor), Ok(()), "below the height: as before");
        on.set_hardening_from(Some(l.height()));
        assert_eq!(refusal(&on, &unknown), TxError::UnknownProgram(ghost));
        let before = on.clone();
        assert_eq!(apply(&mut on, &unknown).map(|_| ()), Err(TxError::UnknownProgram(ghost)));
        assert_eq!(on, before, "a refused registration leaves the ledger untouched");
        assert_eq!(on.validate(&known, &StubExecutor), Ok(()), "a deployed program is named as before");
        apply(&mut on, &known).unwrap();
    }

    /// The fork boundary, through block application (monorepo #100 item 3): the same
    /// `RegisterToken`, naming a program nobody deployed as its authority, is a valid block at
    /// height H − 1 and is refused `UnknownProgram`, by index, in the block at H.
    #[test]
    fn across_the_hardening_height_the_same_program_token_registers_in_block_h_minus_1_and_is_refused_in_block_h() {
        use crate::ledger::hardening_tests::apply_as_block;
        use crate::ledger::BlockError;
        let mut l = ledger();
        let h = l.height() + 2;
        l.set_hardening_from(Some(h));
        let ghost = Hash([0x77; 32]);
        let tx = register(&l, MintAuthority::Program(ghost), 953);
        let tokens = l.tokens().unwrap().len();
        let mut below = l.clone();
        assert_eq!(apply_as_block(&mut below, vec![tx.clone()], &proposer(), h - 1), Ok(()));
        assert_eq!(below.tokens().unwrap().len(), tokens + 1, "registered at H − 1");
        let mut at = l.clone();
        assert_eq!(apply_as_block(&mut at, vec![tx], &proposer(), h), Err(BlockError::InvalidTx { index: 0, error: TxError::UnknownProgram(ghost) }));
        assert_eq!(at, l, "a refused block leaves the ledger untouched");
        // A deployed program is named on both sides.
        let known = register(&l, MintAuthority::Program(pid()), 954);
        for height in [h - 1, h] {
            assert_eq!(apply_as_block(&mut l.clone(), vec![known.clone()], &proposer(), height), Ok(()), "{height}");
        }
    }

    #[test]
    fn a_program_token_registers_under_the_section_with_no_initial_supply() {
        let l = ledger();
        let info = l.tokens().unwrap().get(2).expect("token 2");
        assert_eq!(info.authority, MintAuthority::Program(pid()));
        assert_eq!(info.total_supply, 0);
        let mut tx = register(&l, MintAuthority::Program(pid()), 940);
        if let Action::RegisterToken { initial, .. } = &mut tx.action {
            *initial = Some(crate::types::InitialMint { amount: 5, recipient: recipient(4), r: [7; 8], time: 1, envelope: env() });
        }
        StubExecutor::bind(&mut tx);
        assert_eq!(refusal(&l, &tx), TxError::Token(TokenError::AuthorityNotAllowed));
    }

    #[test]
    fn an_invoke_deposits_writes_pays_and_mints() {
        let mut l = ledger();
        let root0 = l.state_root();
        let supply0 = l.audit().total_supply();
        assert!(l.audit().invariant_holds());
        // Deposit 1 000 RAND units and 500 of token 1; create cell 1; mint 40 of token 2.
        let t = Transition {
            reads: vec![cell(1, 0)],
            writes: vec![cell(1, 5)],
            inflow: Inflow::Deposit,
            pays: vec![],
            mints: vec![pay(2, 40, 1)],
        };
        let tx = invoke(&l, 10, (1_000, 1, 500), t.clone());
        l.validate(&tx, &StubExecutor).unwrap();
        let leaves0 = l.next_index();
        let receipt = apply(&mut l, &tx).unwrap().expect("an invoke has a call's receipt");
        assert_eq!((receipt.program, receipt.tier, receipt.outputs), (pid(), 10, [9, 8, 7, 6, 5, 4, 3, 2]));
        let state = l.program_state().unwrap();
        assert_eq!(state.vault_of(&pid()), vec![(0, 1_000), (1, 500)]);
        assert_eq!(state.cell(&pid(), &key(1)), cell(1, 5).value);
        assert_eq!(state.cells_of(&pid(), None, 10), vec![cell(1, 5)]);
        assert_eq!((state.rand_in, state.rand_out), (1_000, 0));
        assert_eq!(l.tokens().unwrap().get(2).unwrap().total_supply, 40);
        assert_eq!(l.tokens().unwrap().get(1).unwrap().total_supply, 0, "a deposit moves no supply");
        // The bundle's four leaves, then the one minted note, at the bundle's time.
        assert_eq!(l.next_index(), leaves0 + 5);
        assert!(l.has_commitment(&payout_commitment(&t.mints[0], 1, &StubExecutor)));
        assert_ne!(l.state_root(), root0);
        assert_eq!(l.audit().total_supply(), supply0, "RAND moved from the pool into a vault");
        assert!(l.audit().invariant_holds());

        // Pay 300 RAND and 200 of token 1 back out, burn 15 of token 2, rewrite the cell.
        let t = Transition {
            reads: vec![cell(1, 5)],
            writes: vec![cell(1, 6)],
            inflow: Inflow::Burn,
            pays: vec![pay(0, 300, 2), pay(1, 200, 3)],
            mints: vec![],
        };
        let tx = invoke(&l, 20, (0, 2, 15), t);
        apply(&mut l, &tx).unwrap();
        let state = l.program_state().unwrap();
        assert_eq!(state.vault_of(&pid()), vec![(0, 700), (1, 300)]);
        assert_eq!((state.rand_in, state.rand_out, state.rand_held()), (1_000, 300, 700));
        assert_eq!(l.tokens().unwrap().get(2).unwrap().total_supply, 25);
        assert_eq!(l.audit().total_supply(), supply0);
        assert!(l.audit().invariant_holds());
        assert_eq!((l.audit().program_rand_out, l.audit().program_rand_held), (300, 700));

        // Writing zeros removes the cell, and draining a vault row removes the row.
        let t = Transition { reads: vec![], writes: vec![cell(1, 0)], pays: vec![pay(1, 300, 4)], ..empty() };
        let tx = invoke(&l, 30, (0, 0, 0), t);
        apply(&mut l, &tx).unwrap();
        let state = l.program_state().unwrap();
        assert_eq!(state.cell_count(), 0);
        assert_eq!(state.vault_of(&pid()), vec![(0, 700)]);
    }

    #[test]
    fn a_transition_may_pay_out_of_what_it_deposits_and_no_more() {
        let l = ledger();
        let t = Transition { pays: vec![pay(0, 1_000, 1)], ..empty() };
        l.validate(&invoke(&l, 10, (1_000, 0, 0), t), &StubExecutor).unwrap();
        let t = Transition { pays: vec![pay(0, 1_001, 1)], ..empty() };
        assert_eq!(
            refusal(&l, &invoke(&l, 10, (1_000, 0, 0), t)),
            ps(ProgramStateError::VaultShort { asset: 0, have: 1_000, want: 1_001 })
        );
        // Two pays of one asset are judged together.
        let t = Transition { pays: vec![pay(0, 600, 1), pay(0, 600, 2)], ..empty() };
        assert_eq!(
            refusal(&l, &invoke(&l, 10, (1_000, 0, 0), t)),
            ps(ProgramStateError::VaultShort { asset: 0, have: 400, want: 600 })
        );
    }

    #[test]
    fn a_stale_read_is_refused_and_a_fresh_one_applies() {
        let mut l = ledger();
        let tx = invoke(&l, 10, (0, 0, 0), Transition { writes: vec![cell(1, 5)], ..empty() });
        apply(&mut l, &tx).unwrap();
        // Proved against the cell's old value (absent).
        let stale = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 7)], ..empty() });
        let TxError::ProgramState(ProgramStateError::StaleRead { key: k }) = refusal(&l, &stale) else { panic!("stale") };
        assert_eq!(k, key_hex(&key(1)));
        let fresh = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(1, 5)], writes: vec![cell(1, 7)], ..empty() });
        apply(&mut l, &fresh).unwrap();
        assert_eq!(l.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 7).value);
    }

    /// A proof's verdict — admission's, or a node's cached copy of it — vouches for the proof,
    /// never for the transaction's reads: a transaction admitted at one state is refused at
    /// another on the comparison (step 7), before its proof is looked at.
    #[test]
    fn an_admitted_invoke_is_refused_at_apply_on_a_stale_read() {
        let mut l = ledger();
        let admitted = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 7)], ..empty() });
        l.validate(&admitted, &StubExecutor).unwrap();
        let tx = invoke(&l, 10, (0, 0, 0), Transition { writes: vec![cell(1, 5)], ..empty() });
        apply(&mut l, &tx).unwrap();
        let err = l.apply_tx(&admitted, &proposer().address(), &StubExecutor).unwrap_err();
        assert!(matches!(err, TxError::ProgramState(ProgramStateError::StaleRead { .. })), "{err:?}");
    }

    #[test]
    fn two_invokes_in_a_block_apply_on_disjoint_cells_and_conflict_on_one() {
        let l = ledger();
        let a = invoke(&l, 10, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 5)], ..empty() });
        let b = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(2, 0)], writes: vec![cell(2, 5)], ..empty() });
        let c = invoke(&l, 30, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 9)], ..empty() });
        let mut both = l.clone();
        both.apply_transactions(&[a.clone(), b], &proposer().address(), &StubExecutor).unwrap();
        assert_eq!(both.program_state().unwrap().cell_count(), 2);
        let mut clash = l.clone();
        let err = clash.apply_transactions(&[a, c], &proposer().address(), &StubExecutor).unwrap_err();
        assert!(
            matches!(&err, BlockError::InvalidTx { index: 1, error: TxError::ProgramState(ProgramStateError::StaleRead { .. }) }),
            "{err:?}"
        );
        assert_eq!(clash, l, "a refused block leaves the ledger as it was");
    }

    /// BIND-1 (audit v6) beside RPL-2: an invoke's call proof is made over the call binding in
    /// the chain's binding domain, as a call's is (`Transaction::call_binding` takes it, and
    /// `Ledger::invoke_segment` passes the ledger's own). An invoke proved for a
    /// `binding_domain: 1` chain verifies there and is refused by a chain-id-form chain of the
    /// same id, and the reverse — the bundle bound for the judging chain each time, so what is
    /// refused is the call proof.
    #[test]
    fn an_invokes_call_proof_is_bound_to_the_chains_binding_domain() {
        use crate::types::BindingDomain;
        let chain_id_form = ledger();
        let mut genesis_bound = ledger();
        genesis_bound.set_binding_domain(BindingDomain::Genesis(Hash([0x5a; 32])));
        let t = Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 5)], pays: vec![pay(0, 10, 1)], ..empty() };
        // The call proof made over `proved_on`'s segment, the bundle bound for `judge`.
        let made = |proved_on: &Ledger, judge: &Ledger| {
            let mut tx = Transaction::shielded(
                CHAIN,
                bundle(judge, 10, FEE, 1_000, 0, 0),
                Action::Invoke { program: pid(), proof: Vec::new(), input_envelope: None, transition: t.clone() },
            );
            let record = proved_on.program(&pid()).expect("deployed");
            let segment = proved_on.invoke_segment(record, &tx).expect("a segment").expect("an invoke with a bundle");
            let Action::Invoke { proof, .. } = &mut tx.action else { panic!("an invoke") };
            *proof = StubExecutor::make_proof_with_public(&pid(), 10, [9, 8, 7, 6, 5, 4, 3, 2], &segment);
            StubExecutor::bind_in(&mut tx, judge.binding_domain());
            tx
        };
        let wrong = TxError::InvalidProof(crate::confidential::ConfidentialError::InvalidProof("PublicValues".into()));
        genesis_bound.validate(&made(&genesis_bound, &genesis_bound), &StubExecutor).expect("proved for the genesis-bound chain");
        chain_id_form.validate(&made(&chain_id_form, &chain_id_form), &StubExecutor).expect("proved for the chain-id chain");
        assert_eq!(refusal(&chain_id_form, &made(&genesis_bound, &chain_id_form)), wrong, "a domain-1 proof on a domain-0 chain");
        assert_eq!(refusal(&genesis_bound, &made(&chain_id_form, &genesis_bound)), wrong, "a domain-0 proof on a domain-1 chain");
    }

    #[test]
    fn the_proof_is_bound_to_the_transition_the_burns_and_the_recipients() {
        let l = ledger();
        let t = Transition {
            reads: vec![cell(1, 0)],
            writes: vec![cell(1, 5)],
            inflow: Inflow::Deposit,
            pays: vec![pay(0, 10, 1)],
            mints: vec![pay(2, 40, 2)],
        };
        let good = invoke(&l, 10, (1_000, 1, 500), t);
        l.validate(&good, &StubExecutor).unwrap();
        type Change = fn(&mut Transaction);
        fn tr(t: &mut Transaction) -> &mut Transition {
            let Action::Invoke { transition, .. } = &mut t.action else { panic!("an invoke") };
            transition
        }
        let cases: Vec<(&str, Change)> = vec![
            ("a written value", |t| tr(t).writes[0].value[1] = 77),
            ("a written key", |t| tr(t).writes[0].key[7] = 1),
            ("a pay's amount", |t| tr(t).pays[0].amount = 11),
            ("a mint's amount", |t| tr(t).mints[0].amount = 41),
            ("a pay's recipient", |t| tr(t).pays[0].recipient.pk = [9; 8]),
            ("a mint's blinding", |t| tr(t).mints[0].r = [9; 8]),
            ("an envelope", |t| tr(t).mints[0].envelope.body[0] ^= 1),
            ("burn_r", |t| t.bundle.as_mut().unwrap().burn_r = 999),
            ("burn_a", |t| t.bundle.as_mut().unwrap().burn_a = 501),
        ];
        for (name, change) in cases {
            let mut tx = good.clone();
            change(&mut tx);
            // The copier re-makes the bundle's digest and binding but cannot re-make the call proof.
            let b = tx.bundle.as_mut().unwrap();
            let d = StubExecutor.bundle_digest(&b.digest_input());
            b.proof = StubExecutor::make_bundle_proof(&HC, &d, &[0; 8]);
            StubExecutor::bind(&mut tx);
            assert_eq!(
                refusal(&l, &tx),
                TxError::InvalidProof(crate::confidential::ConfidentialError::InvalidProof("PublicValues".into())),
                "{name}"
            );
        }
    }

    #[test]
    fn the_shape_rules() {
        let l = ledger();
        let many = |n: u32| (1..=n).map(|i| cell(i, 1)).collect::<Vec<_>>();
        let check = |t: Transition, burns: (u64, u32, u64)| refusal(&l, &invoke(&l, 10, burns, t));
        assert_eq!(check(Transition { reads: many(9), ..empty() }, (0, 0, 0)), ps(ProgramStateError::TooManyReads(9)));
        assert_eq!(check(Transition { writes: many(9), ..empty() }, (0, 0, 0)), ps(ProgramStateError::TooManyWrites(9)));
        let five = Transition { pays: (1..=3).map(|n| pay(0, 1, n)).collect(), mints: vec![pay(2, 1, 4), pay(2, 1, 5)], ..empty() };
        assert_eq!(check(five, (10, 0, 0)), ps(ProgramStateError::TooManyPayouts(5)));
        assert_eq!(
            check(Transition { reads: vec![cell(2, 0), cell(1, 0)], ..empty() }, (0, 0, 0)),
            ps(ProgramStateError::UnorderedKeys)
        );
        assert_eq!(
            check(Transition { writes: vec![cell(1, 1), cell(1, 2)], ..empty() }, (0, 0, 0)),
            ps(ProgramStateError::UnorderedKeys),
            "a key twice is not ascending"
        );
        assert_eq!(check(Transition { inflow: Inflow::Deposit, ..empty() }, (0, 0, 0)), ps(ProgramStateError::InflowWithoutBurn));
        assert_eq!(check(empty(), (0, 1, 5)), ps(ProgramStateError::InflowMissing { asset: 1, amount: 5 }));
        assert_eq!(check(Transition { pays: vec![pay(0, 0, 1)], ..empty() }, (5, 0, 0)), ps(ProgramStateError::ZeroPayout));
        assert_eq!(
            check(Transition { pays: vec![pay(0, 1 << 63, 1)], ..empty() }, (5, 0, 0)),
            ps(ProgramStateError::PayoutTooLarge(1 << 63))
        );
        let mut short = pay(0, 1, 1);
        short.recipient.kem_ek.pop();
        assert!(matches!(
            check(Transition { pays: vec![short], ..empty() }, (5, 0, 0)),
            TxError::Token(TokenError::BadRecipientKey { .. })
        ));
        // Four reads and four writes is 139 words of context: past the 119 that fit beside the
        // binding in a 128-row public table.
        assert_eq!(
            check(Transition { reads: many(4), writes: many(4), ..empty() }, (0, 0, 0)),
            ps(ProgramStateError::ContextTooLong { context: 139, public: 0, max: 119 })
        );
        // A RAND burn through `burn_a` stays refused for an invoke, as for everything.
        assert_eq!(check(Transition { inflow: Inflow::Deposit, ..empty() }, (0, 0, 5)), TxError::NonCanonicalRandBurn(5));
        assert_eq!(refusal(&l, &{
            let mut tx = invoke(&l, 10, (0, 0, 0), empty());
            if let Action::Invoke { program, .. } = &mut tx.action {
                *program = Hash([9; 32]);
            }
            StubExecutor::bind(&mut tx);
            tx
        }), TxError::UnknownProgram(Hash([9; 32])));
    }

    #[test]
    fn only_the_programs_own_token_is_minted_or_burned() {
        let l = ledger();
        let check = |t: Transition, burns: (u64, u32, u64)| refusal(&l, &invoke(&l, 10, burns, t));
        assert_eq!(check(Transition { mints: vec![pay(1, 5, 1)], ..empty() }, (0, 0, 0)), ps(ProgramStateError::NotProgramToken(1)));
        assert_eq!(check(Transition { mints: vec![pay(0, 5, 1)], ..empty() }, (0, 0, 0)), TxError::Token(TokenError::UnknownToken(0)));
        assert_eq!(check(Transition { mints: vec![pay(9, 5, 1)], ..empty() }, (0, 0, 0)), TxError::Token(TokenError::UnknownToken(9)));
        assert_eq!(check(Transition { inflow: Inflow::Burn, ..empty() }, (0, 1, 5)), ps(ProgramStateError::NotProgramToken(1)));
        assert_eq!(
            check(Transition { inflow: Inflow::Burn, ..empty() }, (0, 2, 5)),
            TxError::Token(TokenError::SupplyUnderflow),
            "nothing of token 2 exists yet"
        );
        assert_eq!(check(Transition { inflow: Inflow::Deposit, ..empty() }, (0, 9, 5)), TxError::Token(TokenError::UnknownToken(9)));
        assert_eq!(check(Transition { pays: vec![pay(9, 5, 1)], ..empty() }, (0, 0, 0)), TxError::Token(TokenError::UnknownToken(9)));
        // Another program's invoke cannot touch token 2 either: deploy a second program and try.
        let mut l2 = l.clone();
        let words = vec![0x13u32; 5];
        let deploy = Action::Deploy { base_pc: 0, words: words.clone(), public: vec![] };
        let fee = gas::fee_floor(&deploy);
        let tx = StubExecutor::bound(Transaction::shielded(CHAIN, bundle(&l2, 950, fee, 0, 0, 0), deploy));
        apply(&mut l2, &tx).unwrap();
        let other = program_id(0, &words);
        let mut tx = Transaction::shielded(
            CHAIN,
            bundle(&l2, 10, FEE, 0, 0, 0),
            Action::Invoke {
                program: other,
                proof: Vec::new(),
                input_envelope: None,
                transition: Transition { mints: vec![pay(2, 5, 1)], ..empty() },
            },
        );
        StubExecutor::bind(&mut tx);
        assert_eq!(refusal(&l2, &tx), ps(ProgramStateError::NotProgramToken(2)));
    }

    #[test]
    fn a_created_cell_costs_the_cell_fee_and_a_rewrite_does_not() {
        let mut l = ledger();
        let floor = gas::BUNDLE_BASE + gas::call_fee(10, 0);
        let create = Transition { writes: vec![cell(1, 5), cell(2, 5)], ..empty() };
        let min = floor + 2 * CELL_FEE;
        assert_eq!(
            refusal(&l, &invoke_with(&l, 10, min - 1, (0, 0, 0), create.clone())),
            TxError::FeeTooLow { min, fee: min - 1 }
        );
        let tx = invoke_with(&l, 10, min, (0, 0, 0), create);
        apply(&mut l, &tx).unwrap();
        // Rewriting, deleting and writing zeros over nothing create no cell.
        let rewrite = Transition { writes: vec![cell(1, 6), cell(2, 0), cell(3, 0)], ..empty() };
        assert_eq!(created_cells(l.program_state().unwrap(), &pid(), &rewrite.writes), 0);
        let tx = invoke_with(&l, 20, floor, (0, 0, 0), rewrite);
        apply(&mut l, &tx).unwrap();
    }

    /// Issue #135: under `fees.burn_floor` an invoke's settled floor is the call floor plus the
    /// cell fee for each cell it creates, all burned. A second invoke in the same block writing
    /// the same cell creates nothing and burns no cell fee — and pays no cell fee either, which it
    /// could not, were the first's burn taken after its write (the floor would have read the cell
    /// as existing and burned only the call floor) or the second judged against the block's
    /// parent (where the cell is still absent).
    #[test]
    fn burn_floor_burns_an_invokes_cell_fee_once() {
        let mut l = ledger();
        l.set_fees(crate::ledger::fees::FeesConfig { burn_base: Some(true), subsidy_net_of_fees: None, burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None });
        let p = proposer().address();
        let floor = gas::BUNDLE_BASE + gas::call_fee(10, 0);
        let create = invoke_with(&l, 10, floor + CELL_FEE + 7, (0, 0, 0), Transition { writes: vec![cell(1, 5)], ..empty() });
        let rewrite = invoke_with(&l, 20, floor + 3, (0, 0, 0), Transition { writes: vec![cell(1, 6)], ..empty() });
        assert_eq!(l.settled_floor(&rewrite, None), gas::fee_floor(&rewrite.action), "None is the pre-verify floor");
        // Judged alone against the parent, the rewrite would create the cell and be short of it
        // (refused at the invoke's pre-verify step, which charges the base and the cell fee).
        assert_eq!(refusal(&l, &rewrite), TxError::FeeTooLow { min: gas::BUNDLE_BASE + CELL_FEE, fee: floor + 3 });

        let mut one = l.clone();
        apply(&mut one, &create).unwrap();
        assert_eq!(one.base_fees_burned() - l.base_fees_burned(), floor + CELL_FEE, "the call floor and the cell fee");
        assert_eq!(one.validators()[&p].rewards - l.validators()[&p].rewards, 7);

        let mut both = l.clone();
        both.apply_transactions(&[create, rewrite], &p, &StubExecutor).unwrap();
        assert_eq!(both.base_fees_burned() - one.base_fees_burned(), floor, "the rewrite burns the call floor alone");
        assert_eq!(both.validators()[&p].rewards - one.validators()[&p].rewards, 3);
        assert_eq!(both.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 6).value);
        assert!(both.audit().invariant_holds(), "{:?}", both.audit());
    }

    #[test]
    fn a_payout_note_must_be_new() {
        let mut l = ledger();
        let t = Transition { pays: vec![pay(0, 5, 1)], ..empty() };
        let tx = invoke(&l, 10, (100, 0, 0), t.clone());
        apply(&mut l, &tx).unwrap();
        // The same recipient, amount, blinding and time again is the same leaf.
        let cm = payout_commitment(&t.pays[0], 1, &StubExecutor);
        assert_eq!(refusal(&l, &invoke(&l, 20, (0, 0, 0), t.clone())), TxError::CommitmentExists(cm));
        // And twice inside one transition.
        let twice = Transition { pays: vec![pay(0, 6, 2), pay(0, 6, 2)], ..empty() };
        let cm = payout_commitment(&twice.pays[0], 1, &StubExecutor);
        assert_eq!(refusal(&l, &invoke(&l, 30, (0, 0, 0), twice)), TxError::CommitmentExists(cm));
    }

    /// `still_applies` is `validate`'s state-dependent half, with `validate`'s verdicts: what a
    /// pool asks of a transaction it already verified, at every tip.
    #[test]
    fn still_applies_answers_the_state_rules_alone() {
        let mut l = ledger();
        let fund = invoke(&l, 10, (1_000, 0, 0), empty());
        apply(&mut l, &fund).unwrap();
        let reader = invoke(&l, 20, (0, 0, 0), Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 7)], ..empty() });
        let payer = invoke(&l, 30, (0, 0, 0), Transition { pays: vec![pay(0, 600, 1)], ..empty() });
        let minter = invoke(&l, 40, (0, 0, 0), Transition { mints: vec![pay(2, 5, 3)], ..empty() });
        for tx in [&reader, &payer, &minter, &fund] {
            assert_eq!(still_applies(&l, tx), Ok(()));
            assert_eq!(still_applies(&l, tx), l.validate(tx, &StubExecutor).or_else(|e| match e {
                // `fund`'s own nullifiers are spent by now: not this function's question.
                TxError::Spent(_) => Ok(()),
                e => Err(e),
            }));
        }
        // Another invoke writes the cell `reader` read, and another drains the vault `payer` pays from.
        let writer = invoke(&l, 50, (0, 0, 0), Transition { writes: vec![cell(1, 5)], ..empty() });
        let drain = invoke(&l, 60, (0, 0, 0), Transition { pays: vec![pay(0, 600, 2)], ..empty() });
        l.apply_transactions(&[writer, drain], &proposer().address(), &StubExecutor).unwrap();
        assert_eq!(still_applies(&l, &reader), Err(ps(ProgramStateError::StaleRead { key: key_hex(&key(1)) })));
        assert_eq!(still_applies(&l, &reader), Err(refusal(&l, &reader)), "validate's own verdict");
        assert_eq!(still_applies(&l, &payer), Err(ps(ProgramStateError::VaultShort { asset: 0, have: 400, want: 600 })));
        assert_eq!(still_applies(&l, &payer), Err(refusal(&l, &payer)));
        assert_eq!(still_applies(&l, &minter), Ok(()), "untouched by either");
        // Not an invoke: nothing to ask. Without the section: the gate.
        let deploy = Transaction::shielded(CHAIN, bundle(&l, 70, FEE, 0, 0, 0), Action::None);
        assert_eq!(still_applies(&l, &deploy), Ok(()));
        assert_eq!(still_applies(&ledger_with(false), &reader), Err(ps(ProgramStateError::Disabled)));
        // An oversized transition buys no lookups.
        let many = Transition { reads: (1..=9).map(|i| cell(i, 0)).collect(), ..empty() };
        assert_eq!(still_applies(&l, &invoke(&l, 80, (0, 0, 0), many)), Err(ps(ProgramStateError::TooManyReads(9))));
    }

    /// `Ledger::derived_commitments`: an invoke's payout notes, pays then mints, stamped with the
    /// bundle's time — what a pool claims and an indexer appends — and the singular form's one
    /// note for every other action.
    #[test]
    fn an_invokes_derived_commitments_are_its_payout_notes_in_order() {
        let mut l = ledger();
        let t = Transition { pays: vec![pay(0, 10, 1), pay(0, 20, 2)], mints: vec![pay(2, 40, 3)], ..empty() };
        let tx = invoke(&l, 10, (100, 0, 0), t.clone());
        let time = tx.bundle.as_ref().unwrap().time;
        let want: Vec<Word8> = t.payouts().map(|p| payout_commitment(p, time, &StubExecutor)).collect();
        assert_eq!(l.derived_commitments(&tx, &StubExecutor), want);
        assert_eq!(l.derived_commitment(&tx.action, &StubExecutor), None, "the singular form cannot see the bundle's time");
        let first = l.next_index();
        apply(&mut l, &tx).unwrap();
        assert_eq!(l.next_index(), first + 4 + 3, "the bundle's four, then the three payouts");
        assert!(want.iter().all(|cm| l.has_commitment(cm)));
        // No payouts, no notes; a transition over the cap derives nothing (and is refused).
        assert!(l.derived_commitments(&invoke(&l, 20, (0, 0, 0), empty()), &StubExecutor).is_empty());
        let five = Transition { pays: (1..=5).map(|n| pay(0, 1, n)).collect(), ..empty() };
        assert!(l.derived_commitments(&invoke(&l, 30, (10, 0, 0), five), &StubExecutor).is_empty());
        // Every other action answers as the singular form does.
        let reg = register(&l, MintAuthority::Program(pid()), 960);
        assert_eq!(l.derived_commitments(&reg, &StubExecutor), Vec::<Word8>::new());
    }

    /// The v0.6 canonical-proof rule (`hardening_v6`, which the section requires) reaches an
    /// invoke's call proof as it reaches a call's: a header field the verifier accepts at more
    /// than one value lets whoever relays the transaction re-encode the proof into a second
    /// transaction id, and the call binding blanks the proof, so both ids would verify.
    #[test]
    fn the_canonical_proof_rule_covers_an_invokes_call_proof() {
        let l = ledger();
        let tx = invoke(&l, 10, (0, 0, 0), Transition { writes: vec![cell(1, 5)], ..empty() });
        let Action::Invoke { proof, .. } = &tx.action else { panic!("an invoke") };
        let flagged = proof.clone();
        let check = |p: &[u8]| (p == flagged.as_slice()).then(|| "memory height 17".to_string());
        assert_eq!(
            crate::ledger::non_canonical_proofs(&tx, &check),
            Some(TxError::NonCanonicalProof("call proof: memory height 17".into()))
        );
    }

    /// The context layout is the program ABI: pinned word for word.
    #[test]
    fn the_context_words_are_pinned() {
        let t = Transition {
            reads: vec![Cell { key: [1, 2, 3, 4, 5, 6, 7, 8], value: [11, 12, 13, 14, 15, 16, 17, 18] }],
            writes: vec![Cell { key: [21, 22, 23, 24, 25, 26, 27, 28], value: [31, 32, 33, 34, 35, 36, 37, 38] }],
            inflow: Inflow::Burn,
            pays: vec![pay(3, (7 << 32) | 9, 1)],
            mints: vec![pay(4, 5, 2)],
        };
        let mut want = vec![1, 1, 1, 1, 1, 0xdddd_dddd, 0xcccc_cccc, 2, 6, 0xbbbb_bbbb, 0xaaaa_aaaa];
        want.extend([1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18]);
        want.extend([21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36, 37, 38]);
        want.extend([3, 9, 7, 4, 5, 0]);
        let got = t.context(0xcccc_cccc_dddd_dddd, 6, 0xaaaa_aaaa_bbbb_bbbb);
        assert_eq!(got, want);
        assert_eq!(got.len(), t.context_words());
        assert_eq!(empty().context(0, 0, 0), vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(invoke_segment(&[5, 6], &[7; 8], &[8, 9]), vec![5, 6, 7, 7, 7, 7, 7, 7, 7, 7, 8, 9]);
        // The segment rule at its edges: 119 context words fit beside the binding, 120 do not;
        // a public input moves the edge with it.
        assert!(segment_fits(0, 119) && !segment_fits(0, 120));
        assert!(segment_fits(100, 19) && !segment_fits(100, 20));
        assert!(segment_fits(200, 47) && !segment_fits(200, 48), "a 256-row table");
        assert_eq!((public_table_rows(0), public_table_rows(127), public_table_rows(128)), (128, 128, 256));
        assert_eq!(PROGRAM_FROM[..2], [0x326c_7072, 0x7961_702d]);
    }

    // ── Issue #168: the reference block (`docs/evm-block-context.md`) ──────────────────────────

    const WINDOW: u64 = 256;

    /// [`ledger`] under `program_state.reference_block_window` = [`WINDOW`], with a bundle
    /// window wider than it so a refusal below is the reference block's and not the bundle's.
    fn ledger_at() -> Ledger {
        let mut l = ledger();
        l.set_reference_block_window(WINDOW);
        l.set_proof_window_blocks(Some(1024));
        l
    }

    /// End the block `l` is applying, as a proposer and a replica both do, and open the next at
    /// `timestamp_ms`.
    fn next_block(l: &mut Ledger, timestamp_ms: u64) {
        let h = l.height();
        l.close_block(h, &proposer().address(), 0, 0, &StubExecutor);
        l.set_height(h + 1);
        l.set_timestamp_ms(timestamp_ms);
    }

    /// An `InvokeAt` naming `ref_height`, its call proof left empty and its bundle bound.
    fn unproved_at(l: &Ledger, seed: u32, ref_height: u64, t: Transition) -> Transaction {
        StubExecutor::bound(Transaction::shielded(
            CHAIN,
            bundle(l, seed, FEE, 0, 0, 0),
            Action::InvokeAt { program: pid(), proof: Vec::new(), input_envelope: None, transition: t, ref_height },
        ))
    }

    /// `tx` with its stub call proof made over `segment`, and its bundle bound again.
    fn prove_over(tx: &mut Transaction, segment: &[u32]) {
        let Action::InvokeAt { proof, .. } = &mut tx.action else { panic!("an invoke-at") };
        *proof = StubExecutor::make_proof_with_public(&pid(), 10, [9, 8, 7, 6, 5, 4, 3, 2], segment);
        StubExecutor::bind(tx);
    }

    /// An `InvokeAt` proved over the segment `l` builds for it — `l` must hold `ref_height`.
    fn invoke_at(l: &Ledger, seed: u32, ref_height: u64, t: Transition) -> Transaction {
        let mut tx = unproved_at(l, seed, ref_height, t);
        let segment = l.invoke_segment(l.program(&pid()).unwrap(), &tx).expect("the block is held").expect("a bundle");
        prove_over(&mut tx, &segment);
        tx
    }

    fn write_one() -> Transition {
        Transition { reads: vec![cell(1, 0)], writes: vec![cell(1, 5)], ..empty() }
    }

    /// The version-2 context is the program ABI: pinned word for word, the block words at fixed
    /// offsets before the cells.
    #[test]
    fn the_block_context_words_are_pinned() {
        assert_eq!((CONTEXT_VERSION, CONTEXT_VERSION_BLOCK), (1, 2));
        assert_eq!((CONTEXT_HEADER_WORDS, BLOCK_CONTEXT_WORDS, CONTEXT_HEADER_WORDS_BLOCK), (11, 17, 28));
        assert_eq!((CTX_REF_HEIGHT, CTX_TIMESTAMP, CTX_CHAIN_ID, CTX_BASEFEE, CTX_HAS_RANDOMNESS, CTX_RANDOMNESS), (11, 13, 15, 17, 19, 20));
        let facts = BlockFacts { height: (0x11 << 32) | 0x22, timestamp_ms: ((0x33u64 << 32) | 0x44) * 1000 + 999, basefee: (0x55 << 32) | 0x66, randomness: None };
        assert_eq!(facts.timestamp_secs(), (0x33 << 32) | 0x44, "seconds, rounded down");
        let block = facts.context_words((0x77 << 32) | 0x88);
        assert_eq!(block, [0x22, 0x11, 0x44, 0x33, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // With a beacon value: the flag, then the 32 bytes as eight little-endian words — the
        // other eight words unmoved.
        let bytes: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let lit = BlockFacts { randomness: Some(bytes), ..facts }.context_words((0x77 << 32) | 0x88);
        assert_eq!(lit[..8], block[..8]);
        assert_eq!(lit[8], 1);
        assert_eq!(lit[9..], [0x0403_0201, 0x0807_0605, 0x0c0b_0a09, 0x100f_0e0d, 0x1413_1211, 0x1817_1615, 0x1c1b_1a19, 0x201f_1e1d]);
        assert_eq!(crate::notes::word8_to_bytes(&lit[9..].try_into().unwrap()), bytes);
        let t = Transition {
            reads: vec![Cell { key: [1, 2, 3, 4, 5, 6, 7, 8], value: [11, 12, 13, 14, 15, 16, 17, 18] }],
            writes: vec![Cell { key: [21, 22, 23, 24, 25, 26, 27, 28], value: [31, 32, 33, 34, 35, 36, 37, 38] }],
            inflow: Inflow::Burn,
            pays: vec![pay(3, (7 << 32) | 9, 1)],
            mints: vec![pay(4, 5, 2)],
        };
        // Version 2, then version 1's ten header words unchanged.
        let mut want = vec![2, 1, 1, 1, 1, 0xdddd_dddd, 0xcccc_cccc, 2, 6, 0xbbbb_bbbb, 0xaaaa_aaaa];
        // 11..28: ref_height, timestamp (s), chain id, basefee — low word first — the randomness
        // flag, eight randomness words.
        want.extend([0x22, 0x11, 0x44, 0x33, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // 28..: cells and payouts exactly as version 1 has them from word 11.
        want.extend([1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18]);
        want.extend([21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33, 34, 35, 36, 37, 38]);
        want.extend([3, 9, 7, 4, 5, 0]);
        let got = t.context_at(0xcccc_cccc_dddd_dddd, 6, 0xaaaa_aaaa_bbbb_bbbb, &block);
        assert_eq!(got, want);
        assert_eq!(got.len(), t.context_words_at());
        let v1 = t.context(0xcccc_cccc_dddd_dddd, 6, 0xaaaa_aaaa_bbbb_bbbb);
        assert_eq!((&got[1..11], &got[28..]), (&v1[1..11], &v1[11..]), "version 1's words, moved by the block and nothing else");
        assert_eq!(empty().context_at(0, 0, 0, &[0; 17]).len(), 28);
    }

    /// With the window on, an `InvokeAt` naming a held block validates and applies, and what the
    /// executor is asked to verify is `public ‖ call_binding ‖` the version-2 context whose block
    /// words are the ledger's own record of that block: the proof here is made over a segment
    /// written out by hand, so it verifies only if the ledger built exactly those words.
    #[test]
    fn an_invoke_at_is_verified_over_the_reference_blocks_words_and_applies() {
        let mut l = ledger_at();
        // No `gas` section, so the live price is only a ledger value here; with a high word.
        l.set_gas_prices(gas::GasPrices { gas_price: (3 << 32) | 100, byte_price: 800 });
        let secs: u64 = (5 << 32) | 77;
        next_block(&mut l, secs * 1000 + 999); // block 1 closes; block 2 opens at `secs`
        next_block(&mut l, secs * 1000 + 5_000); // block 2 closes; block 3 opens
        assert_eq!(l.height(), 3);
        assert_eq!(
            l.block_facts().iter().copied().collect::<Vec<_>>(),
            vec![
                BlockFacts { height: 1, timestamp_ms: 1_000_000, basefee: (3 << 32) | 100, randomness: None },
                BlockFacts { height: 2, timestamp_ms: secs * 1000 + 999, basefee: (3 << 32) | 100, randomness: None },
            ]
        );
        let mut tx = unproved_at(&l, 20, 2, write_one());
        let binding = tx.call_binding(&crate::types::BindingDomain::ChainId);
        let mut context = vec![2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        context.extend([2, 0, 77, 5, CHAIN as u32, 0, 100, 3]); // height, seconds, chain id, basefee
        context.extend([0u32; 9]); // no randomness: the flag, then eight zero words
        context.extend(cell(1, 0).key.iter().chain(&cell(1, 0).value).chain(&cell(1, 5).key).chain(&cell(1, 5).value));
        assert_eq!(context.len(), 28 + 32);
        let segment = [binding.as_slice(), context.as_slice()].concat(); // the program has no public words
        let record = l.program(&pid()).unwrap().clone();
        assert_eq!(l.invoke_segment(&record, &tx), Ok(Some(segment.clone())));
        // The offsets, from the start of the segment: the context follows the eight binding words.
        let ctx = &segment[TX_BINDING_WORDS..];
        assert_eq!(ctx[0], CONTEXT_VERSION_BLOCK);
        assert_eq!((ctx[CTX_REF_HEIGHT], ctx[CTX_REF_HEIGHT + 1]), (2, 0));
        assert_eq!((ctx[CTX_TIMESTAMP], ctx[CTX_TIMESTAMP + 1]), (77, 5));
        assert_eq!((ctx[CTX_CHAIN_ID], ctx[CTX_CHAIN_ID + 1]), (7, 0));
        assert_eq!((ctx[CTX_BASEFEE], ctx[CTX_BASEFEE + 1]), (100, 3));
        assert_eq!(ctx[CTX_HAS_RANDOMNESS], 0);
        assert_eq!(ctx[CTX_RANDOMNESS..CTX_RANDOMNESS + 8], [0; 8]);
        assert_eq!(l.block_context(2).unwrap().1[..], ctx[CONTEXT_HEADER_WORDS..CONTEXT_HEADER_WORDS_BLOCK]);

        // A proof over any other words is not this transaction's: block 1's facts under height
        // 2, a second off, another chain id, the version-1 context, a set randomness flag.
        let other = |edit: &dyn Fn(&mut Vec<u32>)| {
            let mut s = segment.clone();
            edit(&mut s);
            let mut t = tx.clone();
            prove_over(&mut t, &s);
            l.validate(&t, &StubExecutor)
        };
        let at = |k: usize| TX_BINDING_WORDS + k;
        for (name, edit) in [
            ("block 1's time", (&|s: &mut Vec<u32>| s[at(CTX_TIMESTAMP)] = 1_000) as &dyn Fn(&mut Vec<u32>)),
            ("a second later", &|s| s[at(CTX_TIMESTAMP)] += 1),
            ("another chain", &|s| s[at(CTX_CHAIN_ID)] += 1),
            ("another price", &|s| s[at(CTX_BASEFEE)] -= 1),
            ("another height", &|s| s[at(CTX_REF_HEIGHT)] = 1),
            ("randomness claimed", &|s| s[at(CTX_HAS_RANDOMNESS)] = 1),
            ("version 1", &|s| {
                s[at(0)] = 1;
                s.drain(at(CONTEXT_HEADER_WORDS)..at(CONTEXT_HEADER_WORDS_BLOCK));
            }),
        ] {
            assert!(matches!(other(edit), Err(TxError::InvalidProof(_))), "{name}: {:?}", other(edit));
        }

        prove_over(&mut tx, &segment);
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()));
        assert_eq!(still_applies(&l, &tx), Ok(()));
        let receipt = apply(&mut l, &tx).unwrap().expect("a call's receipt");
        assert_eq!((receipt.program, receipt.outputs), (pid(), [9, 8, 7, 6, 5, 4, 3, 2]));
        assert_eq!(l.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 5).value);
        // An invoke's fee rules: the cell fee is charged on the cell it creates.
        let cheap = {
            let mut t = unproved_at(&l, 40, 2, Transition { writes: vec![cell(9, 1)], ..empty() });
            t.bundle = Some(bundle(&l, 40, gas::BUNDLE_BASE + CELL_FEE - 1, 0, 0, 0));
            StubExecutor::bound(t)
        };
        assert!(matches!(refusal(&l, &cheap), TxError::FeeTooLow { .. }), "{:?}", refusal(&l, &cheap));
        assert_eq!(cell_fee_of(&l, &cheap.action), CELL_FEE);
        assert_eq!(gas::fee_floor(&cheap.action), gas::fee_floor(&invoke(&l, 41, (0, 0, 0), empty()).action));
        // And its payout notes are derived as an invoke's are.
        let fund = invoke(&l, 50, (1_000, 0, 0), empty());
        apply(&mut l, &fund).unwrap();
        let paying = invoke_at(&l, 60, 1, Transition { pays: vec![pay(0, 600, 1)], ..empty() });
        let Action::InvokeAt { transition, .. } = &paying.action else { unreachable!() };
        let time = paying.bundle.as_ref().unwrap().time;
        assert_eq!(l.derived_commitments(&paying, &StubExecutor), vec![payout_commitment(&transition.pays[0], time, &StubExecutor)]);
        apply(&mut l, &paying).unwrap();
        assert_eq!(l.program_state().unwrap().vault(&pid(), 0), 400);
    }

    /// The window off — chain 21, and every chain cut before the field: the new form is refused
    /// outright at validation and at apply, a block's end records nothing, and an ordinary
    /// invoke is what it was. Without the section the first gate answers, as for an invoke.
    #[test]
    fn without_the_window_an_invoke_at_is_refused_and_no_block_facts_are_kept() {
        let mut l = ledger();
        assert_eq!(l.reference_block_window(), 0);
        next_block(&mut l, 2_000_000);
        next_block(&mut l, 3_000_000);
        assert!(l.block_facts().is_empty(), "nothing is recorded");
        assert_eq!(l.block_facts_at(1), Err(ProgramStateError::ReferenceBlockDisabled));
        let tx = unproved_at(&l, 20, 1, write_one());
        assert_eq!(refusal(&l, &tx), ps(ProgramStateError::ReferenceBlockDisabled));
        assert_eq!(still_applies(&l, &tx), Err(ps(ProgramStateError::ReferenceBlockDisabled)));
        assert_eq!(l.invoke_segment(l.program(&pid()).unwrap(), &tx), Err(ps(ProgramStateError::ReferenceBlockDisabled)), "no segment, never a call's");
        let before = l.clone();
        assert_eq!(apply(&mut l, &tx), Err(ps(ProgramStateError::ReferenceBlockDisabled)));
        assert!(l == before, "nothing written");
        // Even with a proof over words a window would have given it.
        let mut on = l.clone();
        on.set_reference_block_window(WINDOW);
        on.record_block_facts(1, 0);
        let proved = invoke_at(&on, 21, 1, write_one());
        assert_eq!(on.validate(&proved, &StubExecutor), Ok(()));
        assert_eq!(refusal(&l, &proved), ps(ProgramStateError::ReferenceBlockDisabled));
        // An ordinary invoke is untouched by any of it.
        let plain = invoke(&l, 30, (0, 0, 0), write_one());
        assert_eq!(l.validate(&plain, &StubExecutor), Ok(()));
        apply(&mut l, &plain).unwrap();
        // Without the section: `Disabled`, before the window is asked about.
        let bare = ledger_with(false);
        assert_eq!(refusal(&bare, &unproved_at(&bare, 20, 1, write_one())), ps(ProgramStateError::Disabled));
        // Switching the window off drops what a ledger held.
        on.set_reference_block_window(0);
        assert!(on.block_facts().is_empty());
        on.restore_block_facts(vec![BlockFacts { height: 1, timestamp_ms: 1, basefee: 0, randomness: None }]);
        assert!(on.block_facts().is_empty(), "and a store's rows are not taken up");
    }

    /// The reference block must be a closed block inside the window: at a block's apply,
    /// strictly below the including height and at most `window` behind it; on the head's ledger
    /// (a pool), at most the tip. Each failure has its own error, validation and apply agree,
    /// and `still_applies` — the pool's question at every tip — gives validation's verdict.
    #[test]
    fn a_reference_block_outside_the_window_is_refused_by_name() {
        let mut l = ledger_at();
        next_block(&mut l, 2_000_000);
        next_block(&mut l, 3_000_000);
        assert_eq!(l.height(), 3, "applying block 3: blocks 1 and 2 are closed");
        // The including block itself, and one after it.
        for h in [3, 4, u64::MAX] {
            let tx = unproved_at(&l, 20, h, write_one());
            let want = ps(ProgramStateError::FutureReferenceBlock { ref_height: h, newest: Some(2) });
            assert_eq!(refusal(&l, &tx), want, "{h}");
            assert_eq!(still_applies(&l, &tx), Err(want.clone()), "{h}");
            assert_eq!(apply(&mut l.clone(), &tx), Err(want), "{h}");
        }
        // Block 0 is never a reference block: nothing closed it.
        let zero = unproved_at(&l, 20, 0, write_one());
        assert_eq!(refusal(&l, &zero), ps(ProgramStateError::StaleReferenceBlock { ref_height: 0, oldest: 1, window: WINDOW }));
        // Before any block has closed there is nothing to name.
        let fresh = ledger_at();
        assert_eq!(
            refusal(&fresh, &unproved_at(&fresh, 20, 1, write_one())),
            ps(ProgramStateError::FutureReferenceBlock { ref_height: 1, newest: None })
        );

        // Proved against block 2 while it was the newest closed block.
        let tx = invoke_at(&l, 30, 2, write_one());
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()));
        // The last block that may include it is 2 + WINDOW.
        while l.height() < 2 + WINDOW {
            let ts = l.timestamp_ms() + 1_000;
            next_block(&mut l, ts);
        }
        assert_eq!(l.block_facts().len() as u64, WINDOW);
        assert_eq!(l.block_facts().front().map(|f| f.height), Some(2));
        assert_eq!(l.validate(&tx, &StubExecutor), Ok(()), "including − h = window");
        assert_eq!(still_applies(&l, &tx), Ok(()));
        let mut applied = l.clone();
        apply(&mut applied, &tx).unwrap();
        assert_eq!(applied.program_state().unwrap().cell(&pid(), &key(1)), cell(1, 5).value);
        // One block later it has left the window, for good.
        let ts = l.timestamp_ms() + 1_000;
        next_block(&mut l, ts);
        let stale = ps(ProgramStateError::StaleReferenceBlock { ref_height: 2, oldest: 3, window: WINDOW });
        assert_eq!(refusal(&l, &tx), stale);
        assert_eq!(still_applies(&l, &tx), Err(stale.clone()));
        let before = l.clone();
        assert_eq!(apply(&mut l, &tx), Err(stale));
        assert!(l == before, "nothing written");
        // In a block: the block is refused with the transaction's error.
        assert!(l.apply_transactions(std::slice::from_ref(&tx), &proposer().address(), &StubExecutor).is_err());
    }

    /// The ring: one entry per closed block, the newest `window`, re-recording a height replaces
    /// it; inside the ledger's equality (a node holding other facts would refuse proofs its
    /// peers accept) and outside the state root (derived from the chain, like the anchors).
    /// `basefee` is the gas price the block *opened* at — what its own calls paid — not the one
    /// the block-end controller leaves for the next block.
    #[test]
    fn the_block_facts_ring_follows_the_chain() {
        let mut l = ledger_at();
        l.set_gas(Some(gas::GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: gas::bundle_gas_limit_pin(),
            metering: gas::GasMetering::Circuit,
            dynamic: Some(gas::DynamicGas {
                target_block_bytes: 1 << 20,
                target_block_gas: 20_000,
                adjust_bps: 1250,
                min_gas_price: 100,
                min_byte_price: 800,
                max_gas_price: None,
                max_byte_price: None,
                byte_load: None,
            }),
        }));
        let root = l.state_root();
        let off = {
            let mut o = l.clone();
            o.set_reference_block_window(0);
            o
        };
        assert_eq!(off.state_root(), root, "the window is a parameter, not state");
        // Block 1 uses twice its gas target: the price rises 12.5 % for block 2.
        l.close_block(1, &proposer().address(), 0, 40_000, &StubExecutor);
        assert_eq!(l.gas_prices().gas_price, 112);
        assert_eq!(l.block_facts().back(), Some(&BlockFacts { height: 1, timestamp_ms: 1_000_000, basefee: 100, randomness: None }));
        l.set_height(2);
        l.set_timestamp_ms(1_004_000);
        l.close_block(2, &proposer().address(), 0, 20_000, &StubExecutor);
        assert_eq!(l.block_facts().back(), Some(&BlockFacts { height: 2, timestamp_ms: 1_004_000, basefee: 112, randomness: None }));
        // Outside the root, inside equality.
        let mut same_state = l.clone();
        same_state.record_block_facts(2, 113);
        assert_eq!(same_state.block_facts().len(), 2, "re-recording a height replaces its entry");
        assert_eq!(same_state.state_root(), l.state_root());
        assert!(same_state != l);
        same_state.record_block_facts(2, 112);
        assert!(same_state == l);
        // The newest `window`.
        for h in 3..=WINDOW + 5 {
            l.set_height(h);
            l.close_block(h, &proposer().address(), 0, 20_000, &StubExecutor);
        }
        assert_eq!(l.block_facts().len() as u64, WINDOW);
        assert_eq!((l.block_facts().front().unwrap().height, l.block_facts().back().unwrap().height), (6, WINDOW + 5));
        assert_eq!(l.block_facts_at(6).map(|f| f.height), Ok(6));
        assert_eq!(l.block_facts_at(5), Err(ProgramStateError::StaleReferenceBlock { ref_height: 5, oldest: 6, window: WINDOW }));
        // A restored ring is trimmed to the window in force.
        let all: Vec<BlockFacts> = l.block_facts().iter().copied().collect();
        let mut narrow = l.clone();
        narrow.set_reference_block_window(WINDOW);
        narrow.restore_block_facts(all.clone());
        assert!(narrow == l);
        let mut wide = (1..6).map(|h| BlockFacts { height: h, timestamp_ms: 0, basefee: 0, randomness: None }).collect::<Vec<_>>();
        wide.extend(all);
        narrow.restore_block_facts(wide);
        assert!(narrow == l, "older rows than the window are dropped");
    }

    /// The segment rule counts the block words: a transition that fits version 1's context to
    /// the word does not fit version 2's.
    #[test]
    fn the_segment_rule_counts_the_block_context() {
        let mut l = ledger_at();
        next_block(&mut l, 2_000_000);
        let t = Transition {
            reads: (1..=3).map(|i| cell(i, 0)).collect(),
            writes: (1..=3).map(|i| cell(i, 7)).collect(),
            mints: (0..4).map(|i| pay(2, 5, 10 + i)).collect(),
            ..empty()
        };
        assert_eq!((t.context_words(), t.context_words_at()), (119, 136));
        assert_eq!(l.validate(&invoke(&l, 20, (0, 0, 0), t.clone()), &StubExecutor), Ok(()), "version 1: exactly fits");
        assert_eq!(
            refusal(&l, &unproved_at(&l, 30, 1, t)),
            ps(ProgramStateError::ContextTooLong { context: 136, public: 0, max: 119 })
        );
    }

    /// The state-root component and its place in the root: pinned, and absent without the section.
    #[test]
    fn the_root_is_pinned_and_a_chain_without_the_section_keeps_its_root() {
        let bare = ledger_with(false);
        let mut with = bare.clone();
        with.set_program_state(Some(ProgramState::default()));
        let empty_root = ProgramState::default().root();
        let mut buf = Vec::new();
        buf.extend_from_slice(Hash::ZERO.as_bytes());
        buf.extend_from_slice(Hash::ZERO.as_bytes());
        assert_eq!(empty_root, Hash::digest_domain(b"rand-program-state-1", &buf));
        assert_ne!(with.state_root(), bare.state_root());
        // `cell_fee` and the two RAND counters are outside the root.
        let mut s = ProgramState { cell_fee: 9, rand_in: 5, rand_out: 2, ..ProgramState::default() };
        assert_eq!(s.root(), empty_root);
        s.write(&pid(), &cell(1, 5));
        s.set_vault(&pid(), 3, 77);
        let leaf = |domain: &[u8], parts: &[&[u8]]| Hash::digest_domain(domain, &parts.concat());
        let c = leaf(b"rand-program-cell-1", &[pid().as_bytes(), &word8_to_bytes(&key(1)), &word8_to_bytes(&cell(1, 5).value)]);
        let v = leaf(b"rand-program-vault-1", &[pid().as_bytes(), &3u32.to_be_bytes(), &77u64.to_be_bytes()]);
        let want = leaf(b"rand-program-state-1", &[merkle_root(&[c]).as_bytes(), merkle_root(&[v]).as_bytes()]);
        assert_eq!(s.root(), want);
        // Every field moves it.
        let mut t = s.clone();
        t.write(&pid(), &cell(1, 6));
        assert_ne!(t.root(), s.root());
        let mut t = s.clone();
        t.set_vault(&pid(), 3, 78);
        assert_ne!(t.root(), s.root());
        let mut t = s.clone();
        t.write(&Hash([1; 32]), &cell(1, 5));
        assert_ne!(t.root(), s.root());
    }

    #[test]
    fn cells_page_in_key_order_per_program() {
        let mut s = ProgramState::default();
        let other = Hash([0xff; 32]);
        for k in [3u32, 1, 2] {
            s.write(&pid(), &cell(k, k));
        }
        s.write(&other, &cell(1, 9));
        s.write(&Hash([0; 32]), &cell(9, 9));
        assert_eq!(s.cells_of(&pid(), None, 10), vec![cell(1, 1), cell(2, 2), cell(3, 3)]);
        assert_eq!(s.cells_of(&pid(), None, 2), vec![cell(1, 1), cell(2, 2)]);
        assert_eq!(s.cells_of(&pid(), Some(&key(2)), 10), vec![cell(3, 3)]);
        assert_eq!(s.cells_of(&pid(), Some(&key(3)), 10), vec![]);
        assert_eq!(s.cells_of(&other, None, 10), vec![cell(1, 9)]);
    }
}
