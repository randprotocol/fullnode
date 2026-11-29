//! RPL-3 perps from the wallet's side: what `rand perp …` builds, signs, checks and proves
//! (`docs/cli.md`, the `rand perp` section).
//!
//! - **Keys.** A trading key — and a validator's oracle key — is a Dilithium2 key file in
//!   `rand-node keygen`'s `{seed, address, public_key}` shape, read and written by the token
//!   authority's own loader and writer ([`wallet::load_authority_key`],
//!   [`wallet::write_authority_key`]). The account a key owns is [`account_id`] of its public key.
//! - **Signed actions.** An order, a cancel, a withdrawal request and an oracle submission are
//!   bundle-less: each is signed over [`Transaction::perp_sign_message`] ([`sign_perp`]) and sent
//!   as is ([`submit_perp_signed`]). Nonces come from the account the node serves
//!   ([`next_nonce`]); an oracle's is the wall clock in milliseconds.
//! - **Deposits** ride a bundle that burns the collateral ([`submit_perp_deposit`]).
//! - **Withdrawals** carry the note the chain will pay: this wallet's address, a fresh blinding
//!   `r`, the request's `time` (a chain height, as a bundle's `time` is) and an envelope sealed to
//!   this wallet ([`withdraw_action`]). The ledger pays it as
//!   `note_commitment(recipient.pk, PERP_FROM, amount, collateral, time, r)` and appends the
//!   request's envelope beside it, so the ordinary scan's trial decryption finds it. The engine
//!   pays a request in full or not at all, so the sealed amount is the paid amount.
//! - **State proofs** ([`prove_and_submit_state_proof`]): a `perp-prover` job is re-hashed here —
//!   roots, block digests, payouts digest — and held to the chain's proved root and recorded
//!   digests before a cycle is proved, then proved with the engine image and submitted.

use crate::wallet::{self, Burn, NoteStore, Proving, Submission, Wallet};
use crate::RpcClient;
use anyhow::{anyhow, bail, Context, Result};
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::ledger::perps::{
    account_id, domain, payouts_digest, perp_digest, state_proof_segment, PerpOrderBody,
    PerpPayout, PerpPrice, MAX_PERP_PAYOUTS, PERP_FROM,
};
pub use randprotocol_core::ledger::perps::{canonical_input_log_height, canonical_witness_words, segment_public_log_height};
use randprotocol_core::notes::{word8_from_hex, EnvelopeFormat, Word8};
use randprotocol_core::{Action, BindingDomain, Hash, Keypair, PublicKey, Signature, Transaction};
use randprotocol_zkvm::address::seal_note_as;
use randprotocol_zkvm::executor::ZkExecutor;
use randprotocol_zkvm::machine::{Backend, FriProfile, Tier, TIERS};
use randprotocol_zkvm::notes::Note;
use randprotocol_zkvm::viewing::TxKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Instant;

// ---------------------------------------------------------------- keys and signatures

/// A trading or oracle key: a Dilithium2 key file in `rand-node keygen`'s shape.
pub fn load_dilithium_key(path: &Path) -> Result<Keypair> {
    wallet::load_authority_key(path)
}

/// `rand perp keygen`: a fresh Dilithium2 key file at `path` (mode 0600, refusing to overwrite),
/// in the shape [`load_dilithium_key`] and `rand-node` read.
pub fn write_dilithium_key(path: &Path) -> Result<Keypair> {
    let kp = Keypair::generate();
    wallet::write_authority_key(&kp, path)?;
    Ok(kp)
}

/// `action` with its signature made by `kp` over [`Transaction::perp_sign_message`] — the
/// message the ledger verifies, over the chain's binding domain (BIND-1: `domain` is what
/// [`RpcClient::binding_domain`] answers for the chain). An action that is not one of the four
/// signed perp variants is returned unchanged.
pub fn sign_perp(
    domain: &BindingDomain,
    chain_id: u64,
    kp: &Keypair,
    mut action: Action,
) -> Action {
    let Some(msg) = Transaction::perp_sign_message(domain, chain_id, &action) else {
        return action;
    };
    // `perp_sign_message` answers `Some` for exactly these four variants (its own match is
    // exhaustive over `Action`), so the `else` is unreachable for a message that was made.
    let (Action::PerpOrder { signature, .. }
    | Action::PerpCancel { signature, .. }
    | Action::PerpWithdraw { signature, .. }
    | Action::PerpOracle { signature, .. }) = &mut action
    else {
        return action;
    };
    *signature = kp.sign(msg.as_bytes());
    action
}

// ---------------------------------------------------------------- the node's answers

/// The image's program commitment `hc` (what `verify_public` keys on and what the genesis pins
/// as `engine_hc`), in the chain's hex format: each u32 word as 8 little-endian hex characters.
pub fn image_hc(program: &randprotocol_zkvm::isa::Program) -> Word8 {
    program.digest()
}

/// CON-60: the program-table height every proof of `program` declares (the prover's own
/// `program_log_height` of the image's length) — the value of the genesis
/// `perps.engine_program_log_height` pin for this engine image.
pub fn engine_program_log_height(program: &randprotocol_zkvm::isa::Program) -> u8 {
    randprotocol_zkvm::tables::program::program_log_height(program.len())
}

/// Refuse an image whose `hc` is not the chain's `engine_hc`, before any proving.
pub fn check_image_hc(program: &randprotocol_zkvm::isa::Program, engine_hc: &Word8) -> Result<()> {
    let hc = image_hc(program);
    if hc != *engine_hc {
        bail!(
            "the image's engine hash {} is not the chain's engine_hc {}; the genesis pins another \
             engine (or the .hc file is in another byte order)",
            randprotocol_core::notes::word8_to_hex(&hc),
            randprotocol_core::notes::word8_to_hex(engine_hc)
        );
    }
    Ok(())
}

/// A u64 off an RPC answer, a JSON number or a decimal string.
fn u64_of(v: &Value, what: &str) -> Result<u64> {
    crate::amount_field(v).ok_or_else(|| anyhow!("rand_getPerps: {what} is not a u64 ({v})"))
}

fn word8_of(v: &Value, what: &str) -> Result<Word8> {
    v.as_str()
        .and_then(word8_from_hex)
        .ok_or_else(|| anyhow!("{what} is not 64 hex characters ({v})"))
}

/// The fields of `rand_getPerps` the wallet acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpsState {
    pub collateral_asset: u32,
    pub max_tier: u8,
    pub max_window_blocks: u64,
    pub engine_hc: Word8,
    pub proved_root: Word8,
    pub proved_height: u64,
    /// PERP-101: blocks without perp inputs are elided from windows (`false` from a node that
    /// predates the field), and the most heights one window spans then (0 without).
    pub sparse_windows: bool,
    pub max_window_heights: u64,
    /// CON-60: the genesis engine program-height pin, 0 when unset (chain 21) or from a node that
    /// predates the field (absent or `null`).
    pub engine_program_log_height: u8,
    /// The recorded heights no state proof has covered, ascending: the blocks the next window
    /// runs the engine over.
    pub pending_heights: Vec<u64>,
    /// CON-601: the shapes of the genesis' pinned state-proof keys (`state_proof_keys`), empty
    /// when unset (chain 21) or from a node that predates the field. Set, a proof of any other
    /// shape is refused by every node, so `rand perp prove` proves at the canonical shape only.
    pub state_proof_keys: Vec<randprotocol_core::confidential::ProofShape>,
    /// Engine v2 fork (`rand_getPerps.engine_v2`): the V2 image's hc, the fork height (a window
    /// ending at or above it is verified against that hc) and its program height. `None` on a
    /// chain without the fork, or from a node that predates the field.
    pub engine_v2: Option<(Word8, u64, u8)>,
    /// Engine v2 fork: the block that records the `Upgrade` (`rand_getPerps.upgraded_height`);
    /// from it on a deposit must be `PerpDepositRefundable`. `None` before it, and without the fork.
    pub upgraded_height: Option<u64>,
}

impl PerpsState {
    /// The program commitment a state proof over a window ending at `to_height` is verified
    /// against: the V2 image's from the fork height on, the genesis `engine_hc` before it.
    pub fn hc_for(&self, to_height: u64) -> Word8 {
        match self.engine_v2 {
            Some((hc, fork_height, _)) if to_height >= fork_height => hc,
            _ => self.engine_hc,
        }
    }

    /// The engine program-height pin a window ending at `to_height` is checked against (CON-60):
    /// the V2 image's from the fork height on, the genesis `engine_program_log_height` before it.
    pub fn program_log_height_for(&self, to_height: u64) -> u8 {
        match self.engine_v2 {
            Some((_, fork_height, plh)) if to_height >= fork_height => plh,
            _ => self.engine_program_log_height,
        }
    }

    /// Whether the chain has fixed its engine-v2 upgrade: every deposit is then refundable.
    pub fn upgraded(&self) -> bool {
        self.upgraded_height.is_some()
    }

    /// Decode `rand_getPerps`; a chain without the `perps` section (`{"enabled": false}`) is an
    /// error, since every perp action is refused there.
    pub fn from_json(v: &Value) -> Result<PerpsState> {
        if v["enabled"] != Value::Bool(true) {
            bail!("this chain has no perps section (rand_getPerps: enabled is not true)");
        }
        Ok(PerpsState {
            collateral_asset: u32::try_from(u64_of(&v["collateral_asset"], "collateral_asset")?)?,
            max_tier: u8::try_from(u64_of(&v["max_tier"], "max_tier")?)?,
            max_window_blocks: u64_of(&v["max_window_blocks"], "max_window_blocks")?,
            engine_hc: word8_of(&v["engine_hc"], "rand_getPerps.engine_hc")?,
            proved_root: word8_of(&v["proved_root"], "rand_getPerps.proved_root")?,
            proved_height: u64_of(&v["proved_height"], "proved_height")?,
            sparse_windows: v["sparse_windows"].as_bool().unwrap_or(false),
            max_window_heights: match &v["max_window_heights"] {
                Value::Null => 0,
                h => u64_of(h, "max_window_heights")?,
            },
            engine_program_log_height: match &v["engine_program_log_height"] {
                Value::Null => 0,
                h => u8::try_from(u64_of(h, "engine_program_log_height")?)?,
            },
            pending_heights: match v["pending_heights"].as_array() {
                Some(a) => a.iter().map(|h| u64_of(h, "pending_heights")).collect::<Result<_>>()?,
                None => Vec::new(),
            },
            state_proof_keys: match v["state_proof_keys"].as_array() {
                Some(a) => a
                    .iter()
                    .map(|k| {
                        serde_json::from_value::<randprotocol_core::ledger::perps::StateProofKeyPin>(k.clone())
                            .map(|k| k.shape())
                            .map_err(|e| anyhow!("rand_getPerps.state_proof_keys: {e}"))
                    })
                    .collect::<Result<_>>()?,
                None => Vec::new(),
            },
            engine_v2: match &v["engine_v2"] {
                Value::Null => None,
                e => Some((
                    word8_of(&e["hc"], "rand_getPerps.engine_v2.hc")?,
                    u64_of(&e["fork_height"], "engine_v2.fork_height")?,
                    match &e["program_log_height"] {
                        Value::Null => 0,
                        h => u8::try_from(u64_of(h, "engine_v2.program_log_height")?)?,
                    },
                )),
            },
            upgraded_height: match &v["upgraded_height"] {
                Value::Null => None,
                h => Some(u64_of(h, "upgraded_height")?),
            },
        })
    }

    pub async fn fetch(rpc: &RpcClient) -> Result<PerpsState> {
        PerpsState::from_json(&rpc.get_perps().await?)
    }
}

/// One trading account as `rand_getPerpAccount` serves it (the fields the wallet reads).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PerpAccountJson {
    pub account: String,
    pub trading_key: String,
    #[serde(deserialize_with = "crate::u64_string_or_number")]
    pub nonce_high: u64,
}

/// The account `id` as the node holds it, `None` when it holds none.
pub async fn fetch_account(rpc: &RpcClient, id: &Word8) -> Result<Option<PerpAccountJson>> {
    rpc.get_perp_account(id)
        .await?
        .map(|v| serde_json::from_value(v).context("decoding rand_getPerpAccount"))
        .transpose()
}

/// The nonce the next signed action of an account takes: one past its highest used nonce, or
/// 1 for an account the exchange does not hold yet. Always free in the ledger's window.
pub fn next_nonce(account: Option<&PerpAccountJson>) -> u64 {
    account.map_or(1, |a| a.nonce_high.saturating_add(1))
}

/// `--nonce` when given, else [`next_nonce`] of the account as the node holds it now.
pub async fn resolve_nonce(rpc: &RpcClient, account: &Word8, explicit: Option<u64>) -> Result<u64> {
    match explicit {
        Some(n) => Ok(n),
        None => Ok(next_nonce(fetch_account(rpc, account).await?.as_ref())),
    }
}

// ---------------------------------------------------------------- building actions

/// An order body from the command line: `side` buy|sell, `kind` limit|market, `tif`
/// gtc|ioc|post. A limit order needs a price; a market order takes none (the ledger requires
/// its price be 0).
#[allow(clippy::too_many_arguments)]
pub fn order_body(
    nonce: u64,
    market: u32,
    side: &str,
    kind: &str,
    tif: &str,
    reduce_only: bool,
    price: Option<u64>,
    size: u64,
) -> Result<PerpOrderBody> {
    let side = match side {
        "buy" => 0,
        "sell" => 1,
        o => bail!("--side {o}: buy or sell"),
    };
    let kind_code = match kind {
        "limit" => 0,
        "market" => 1,
        o => bail!("--kind {o}: limit or market"),
    };
    let tif = match tif {
        "gtc" => 0,
        "ioc" => 1,
        "post" => 2,
        o => bail!("--tif {o}: gtc, ioc or post"),
    };
    let price = match (kind_code, price) {
        (0, Some(p)) if p > 0 => p,
        (0, _) => bail!("a limit order needs --price (in ticks' units, above 0)"),
        (_, None) => 0,
        (_, Some(_)) => bail!("a market order takes no --price"),
    };
    if size == 0 {
        bail!("--size 0 orders nothing");
    }
    Ok(PerpOrderBody {
        nonce,
        market,
        side,
        kind: kind_code,
        tif,
        reduce_only,
        price,
        size,
    })
}

/// A signed order of the account `kp` owns.
pub fn order_action(
    domain: &BindingDomain,
    chain_id: u64,
    kp: &Keypair,
    body: PerpOrderBody,
) -> Action {
    sign_perp(
        domain,
        chain_id,
        kp,
        Action::PerpOrder {
            account: account_id(kp.public_key()),
            body,
            signature: Signature::empty(),
        },
    )
}

/// A signed cancel of the order with nonce `target`, in the cancel's own slot `nonce`.
pub fn cancel_action(
    domain: &BindingDomain,
    chain_id: u64,
    kp: &Keypair,
    nonce: u64,
    target: u64,
) -> Action {
    sign_perp(
        domain,
        chain_id,
        kp,
        Action::PerpCancel {
            account: account_id(kp.public_key()),
            nonce,
            target,
            signature: Signature::empty(),
        },
    )
}

/// A signed withdrawal request of `amount` (collateral units) from the account `kp` owns, paid
/// to this wallet: the note the chain will append — `PERP_FROM`, `asset` (the collateral), `time`
/// (a chain height in the bundle time window, as `TokenMint`'s is) and a fresh blinding — and
/// the envelope sealed to this wallet that the ledger emits beside it. Returns the action and
/// that note.
#[allow(clippy::too_many_arguments)]
pub fn withdraw_action(
    w: &Wallet,
    kp: &Keypair,
    domain: &BindingDomain,
    chain_id: u64,
    nonce: u64,
    amount: u64,
    asset: u32,
    time: u32,
    format: EnvelopeFormat,
) -> Result<(Action, Note)> {
    if amount == 0 {
        bail!("a withdrawal of 0 moves nothing");
    }
    let recipient = w.address.clone();
    let note = Note::new(recipient.pk, PERP_FROM, amount, asset, time);
    let envelope = seal_note_as(format, &w.vk, &recipient, &note, &TxKey::random(), "")
        .map_err(|e| anyhow!("sealing the withdrawal envelope: {e}"))?;
    let action = Action::PerpWithdraw {
        account: account_id(kp.public_key()),
        nonce,
        amount,
        recipient,
        r: note.r,
        time,
        envelope,
        signature: Signature::empty(),
    };
    Ok((sign_perp(domain, chain_id, kp, action), note))
}

/// `--price <market>=<units>[,…]`: one price per market, positive, sorted ascending by market
/// (the ledger refuses an unordered or repeated list).
pub fn parse_prices(text: &str) -> Result<Vec<PerpPrice>> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (m, p) = part
            .split_once('=')
            .ok_or_else(|| anyhow!("--price {part}: expected <market>=<units>"))?;
        let market: u32 = m
            .trim()
            .parse()
            .with_context(|| format!("--price {part}: market is not a number"))?;
        let price: u64 = p
            .trim()
            .parse()
            .with_context(|| format!("--price {part}: price is not a number of units"))?;
        if price == 0 {
            bail!("--price {part}: a price of 0 reads as no price");
        }
        out.push(PerpPrice { market, price });
    }
    if out.is_empty() {
        bail!("--price: at least one <market>=<units>");
    }
    out.sort_by_key(|p| p.market);
    if out.windows(2).any(|w| w[0].market == w[1].market) {
        bail!("--price: a market is priced twice");
    }
    Ok(out)
}

/// A validator's signed oracle submission.
pub fn oracle_action(
    domain: &BindingDomain,
    chain_id: u64,
    kp: &Keypair,
    prices: Vec<PerpPrice>,
    nonce: u64,
) -> Action {
    sign_perp(
        domain,
        chain_id,
        kp,
        Action::PerpOracle {
            validator: kp.public_key().clone(),
            prices,
            nonce,
            signature: Signature::empty(),
        },
    )
}

// ---------------------------------------------------------------- submitting

/// A deposit of `amount` of the collateral into the account `trading_key` owns: one bundle that
/// pays the RAND fee and burns `amount` — through `burn_r` when the collateral is RAND (the
/// `Bond` shape, [`wallet::submit`]), through `burn_a`/`burn_asset` for a token (the
/// `TokenBurn` shape) — carrying `Action::PerpDeposit`.
#[allow(clippy::too_many_arguments)]
pub async fn submit_perp_deposit(
    rpc: &RpcClient,
    w: &Wallet,
    store: &mut NoteStore,
    trading_key: &PublicKey,
    amount: u64,
    collateral_asset: u32,
    fee: u64,
    profile: FriProfile,
    proving: &Proving,
    chain_id: u64,
    wait: bool,
) -> Result<Submission> {
    let action = Action::PerpDeposit {
        trading_key: trading_key.clone(),
    };
    submit_perp_deposit_action(
        rpc, w, store, action, amount, collateral_asset, fee, profile, proving, chain_id, wait,
    )
    .await
}

/// Engine v2 fork: a deposit of `amount` into the account `trading_key` owns that names its own
/// refund — the note the chain pays back to this wallet when the engine cannot seat the account
/// (durian.market engine-v2 contract §4): [`PERP_FROM`], the collateral `asset`, `time` (a chain
/// height in the bundle time window) and a fresh blinding, with the envelope sealed to this
/// wallet — a withdrawal request's opening ([`withdraw_action`]). The form every deposit takes
/// once `rand_getPerps` reports `upgraded_height`. Returns the action and the refund note.
pub fn refundable_deposit_action(
    w: &Wallet,
    trading_key: &PublicKey,
    amount: u64,
    asset: u32,
    time: u32,
    format: EnvelopeFormat,
) -> Result<(Action, Note)> {
    if amount == 0 {
        bail!("a deposit of 0 credits nothing");
    }
    let recipient = w.address.clone();
    let note = Note::new(recipient.pk, PERP_FROM, amount, asset, time);
    let envelope = seal_note_as(format, &w.vk, &recipient, &note, &TxKey::random(), "")
        .map_err(|e| anyhow!("sealing the refund envelope: {e}"))?;
    let action = Action::PerpDepositRefundable {
        trading_key: trading_key.clone(),
        recipient,
        r: note.r,
        time,
        envelope,
    };
    Ok((action, note))
}

/// [`submit_perp_deposit`] with the deposit action given — a `PerpDeposit` or (engine v2 fork) a
/// `PerpDepositRefundable` ([`refundable_deposit_action`]); the bundle is the same either way.
#[allow(clippy::too_many_arguments)]
pub async fn submit_perp_deposit_action(
    rpc: &RpcClient,
    w: &Wallet,
    store: &mut NoteStore,
    action: Action,
    amount: u64,
    collateral_asset: u32,
    fee: u64,
    profile: FriProfile,
    proving: &Proving,
    chain_id: u64,
    wait: bool,
) -> Result<Submission> {
    if amount == 0 {
        bail!("a deposit of 0 credits nothing");
    }
    if collateral_asset == 0 {
        return wallet::submit(
            rpc,
            w,
            store,
            None,
            action,
            fee,
            Burn::rand(amount),
            profile,
            proving,
            chain_id,
            wait,
        )
        .await;
    }
    let spend = wallet::Spend {
        asset: collateral_asset,
        to: None,
        memo: "",
        fee,
        burn_a: amount,
        burn_r: 0,
        prover_fee: None,
    };
    let burn = Burn::Asset {
        index: collateral_asset,
        amount,
    };
    wallet::submit_spend(
        rpc, w, store, spend, action, burn, profile, proving, None, chain_id, wait,
    )
    .await
}

/// A signed perp action (order, cancel, withdrawal, oracle) or a state proof, sent bundle-less;
/// with `wait`, until it commits (a rejection is an error).
pub async fn submit_perp_signed(
    rpc: &RpcClient,
    chain_id: u64,
    action: Action,
    wait: bool,
) -> Result<Hash> {
    crate::governance::submit_bundle_less(rpc, chain_id, action, wait).await
}

// ---------------------------------------------------------------- state proofs

/// The block of a [`ProveJob`]: its height and its perp input words (`rand_getPerpInputs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBlock {
    pub height: u64,
    pub words: Vec<u32>,
}

/// `perp-prover`'s prove job (`crates/perp-prover/src/job.rs`), field for field: the window
/// `from_height + 1 ..= to_height`, the engine state words either side of it, the blocks' words,
/// the payouts (`request` as 64 hex) and the fees. Nothing in it is a hash; [`job_segment`]
/// computes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProveJob {
    pub from_height: u64,
    pub to_height: u64,
    pub state_before: Vec<u32>,
    pub state_after: Vec<u32>,
    pub blocks: Vec<JobBlock>,
    pub payouts: Vec<PerpPayout>,
    pub fees: u64,
}

impl ProveJob {
    pub fn load(path: &Path) -> Result<ProveJob> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not a perp prove job", path.display()))
    }

    /// The job's own consistency on a dense chain: [`Self::check_for`] with `sparse` false.
    pub fn check(&self) -> Result<()> {
        self.check_for(false)
    }

    /// The job's own consistency: a non-empty window `from + 1 ..= to` — every height of it
    /// (dense), or strictly ascending heights inside it ending at `to` (`sparse`, PERP-101:
    /// the chain elides blocks without perp inputs) — at most [`MAX_PERP_PAYOUTS`] payouts, each
    /// request at most once, in the engine's order (the ledger's rules for a state proof's list:
    /// the digest binds the order, nothing sorts it).
    pub fn check_for(&self, sparse: bool) -> Result<()> {
        if self.to_height <= self.from_height || self.blocks.is_empty() {
            bail!(
                "the job covers no block ({}..={})",
                self.from_height.saturating_add(1),
                self.to_height
            );
        }
        if sparse {
            let ascending = self.blocks.windows(2).all(|w| w[0].height < w[1].height);
            let inside = self.blocks.first().is_some_and(|b| b.height > self.from_height);
            if !ascending || !inside || self.blocks.last().map(|b| b.height) != Some(self.to_height) {
                bail!(
                    "the job's blocks are not ascending heights inside {}..={} ending at {}",
                    self.from_height.saturating_add(1),
                    self.to_height,
                    self.to_height
                );
            }
        } else if self.blocks.len() as u64 != self.to_height - self.from_height
            || self
                .blocks
                .iter()
                .zip(self.from_height.saturating_add(1)..=self.to_height)
                .any(|(b, h)| b.height != h)
        {
            bail!(
                "the job's blocks are not the consecutive heights {}..={}",
                self.from_height.saturating_add(1),
                self.to_height
            );
        }
        if self.payouts.len() > MAX_PERP_PAYOUTS {
            bail!(
                "the job pays {} withdrawals; a state proof pays at most {MAX_PERP_PAYOUTS}",
                self.payouts.len()
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.payouts.iter().all(|p| seen.insert(p.request)) {
            bail!("the job's payouts name a request more than once");
        }
        Ok(())
    }
}

/// The public segment `job` proves over, `(segment, R_from, R_to)`: both roots and every block
/// digest recomputed from the job's words with `executor`'s Poseidon2 ([`perp_digest`], the
/// guest's chunking), then [`state_proof_segment`] — the segment the ledger builds from its own
/// proved root and recorded digests.
pub fn job_segment(
    job: &ProveJob,
    executor: &dyn ConfidentialExecutor,
) -> (Vec<u32>, Word8, Word8) {
    let r_from = perp_digest(executor, domain::STATE, &job.state_before);
    let r_to = perp_digest(executor, domain::STATE, &job.state_after);
    let digests: Vec<Word8> = job
        .blocks
        .iter()
        .map(|b| perp_digest(executor, domain::BLOCK, &b.words))
        .collect();
    let payouts = payouts_digest(executor, &job.payouts);
    let segment = state_proof_segment(
        job.from_height,
        job.to_height,
        &r_from,
        &r_to,
        &payouts,
        job.fees,
        &digests,
    );
    (segment, r_from, r_to)
}

/// The guest's private witness: `[n_state, state…, n_blocks, (n_words, block…)*]`.
pub fn job_witness(job: &ProveJob) -> Vec<u32> {
    let mut w = Vec::with_capacity(
        2 + job.state_before.len() + job.blocks.iter().map(|b| 1 + b.words.len()).sum::<usize>(),
    );
    w.push(job.state_before.len() as u32);
    w.extend_from_slice(&job.state_before);
    w.push(job.blocks.len() as u32);
    for b in &job.blocks {
        w.push(b.words.len() as u32);
        w.extend_from_slice(&b.words);
    }
    w
}

/// `rand perp prove`: check `job` against the chain, prove it with the engine at `image`, and
/// (unless `!submit`) submit the `PerpStateProof` — waiting for it to commit with `wait`.
/// Returns the transaction hash, the tier and the proof's size.
///
/// Refused, with nothing proved, when the job is not a consecutive window; when it does not
/// start at the chain's `proved_height` or its `R_from` is not the chain's `proved_root` (the
/// prover rolls back on this); when it spans more than `max_window_blocks`; when any block's
/// recomputed digest differs from the one `rand_getPerpInputs` serves, or the node serves none;
/// when the image's `hc` is not the chain's `engine_hc`;
/// and when the engine's dry run does not report the window's block count. After proving,
/// refused when the tier is over the chain's `max_tier` or the proof over `max_proof_bytes`.
#[allow(clippy::too_many_arguments)]
pub async fn prove_and_submit_state_proof(
    rpc: &RpcClient,
    chain_id: u64,
    image: &Path,
    job: &ProveJob,
    tier: Option<u8>,
    profile: FriProfile,
    submit: bool,
    wait: bool,
) -> Result<(Hash, u8, usize)> {
    prove_and_submit_state_proof_shaped(rpc, chain_id, image, job, tier, profile, submit, wait, Some(false), Backend::Cpu).await
}

/// CON-60: whether `rand perp prove` proves at the canonical state-proof shape — `canonical` when
/// the caller chose (`--canonical` / `--smallest`), else only on a chain whose genesis pins the
/// engine's program height (chain 22 on). On a chain without the pin (chain 21) the default is
/// the smallest shape: canonical padding there would put every proof at `max_tier` (18 on chain
/// 21), and without a pin the node has no lineage to reserve keys for anyway.
pub fn proves_canonical(canonical: Option<bool>, state: &PerpsState) -> bool {
    canonical.unwrap_or(state.engine_program_log_height != 0)
}

/// CON-60: `witness` padded with zero words to [`canonical_witness_words`]`(max_tier)`, the
/// length that gives the canonical input height ([`canonical_input_log_height`]). The guest reads
/// only the words its counts name, so the padding changes nothing it computes. Refused when the
/// window's own witness is already longer (prove a shorter window).
pub fn pad_witness_canonical(witness: &mut Vec<u32>, max_tier: u8) -> Result<()> {
    let want = canonical_witness_words(max_tier);
    if witness.len() > want {
        bail!(
            "the window's witness is {} words, past the {want} the canonical shape at tier {max_tier} holds; prove a shorter window",
            witness.len()
        );
    }
    witness.resize(want, 0);
    Ok(())
}

/// [`prove_and_submit_state_proof`], and at the chain's canonical state-proof shape when
/// [`proves_canonical`]`(canonical, ..)` (CON-60, `docs/perps.md`): tier `max_tier` and the
/// witness padded by [`pad_witness_canonical`], the shape every node keeps a key for. A `--tier`
/// other than `max_tier` is refused then. `canonical` is `None` for the chain's default. `backend`
/// is where the proof is made (`--cuda`): the same proof, the same checks.
#[allow(clippy::too_many_arguments)]
pub async fn prove_and_submit_state_proof_shaped(
    rpc: &RpcClient,
    chain_id: u64,
    image: &Path,
    job: &ProveJob,
    tier: Option<u8>,
    profile: FriProfile,
    submit: bool,
    wait: bool,
    canonical: Option<bool>,
    backend: Backend,
) -> Result<(Hash, u8, usize)> {
    let (tx, tier, bytes) = prove_state_proof(rpc, chain_id, image, job, tier, profile, canonical, false, backend).await?;
    let hash = if submit { submit_perp_signed(rpc, chain_id, tx.action, wait).await? } else { tx.hash() };
    Ok((hash, tier, bytes))
}

/// The proving half of `rand perp prove`: every check of [`prove_and_submit_state_proof_shaped`],
/// then the proof, returned as the complete `PerpStateProof` transaction — nothing is submitted.
///
/// With `ahead` (`rand perp prove --out`) the job may start past the chain's `proved_height`: a
/// window is a function of the chain's recorded blocks alone, so a backlog can be proved on
/// several machines at once and submitted in order later ([`submit_state_proof_tx`]). Its
/// `R_from` cannot be compared to a root the chain has not reached yet — the proof binds it, and
/// the ledger refuses the transaction at inclusion if the chain got to another root — so that
/// one check is made only when the job does start at the proved height. A job from below the
/// proved height is refused as before, and so is every other mismatch: the recorded heights of
/// the span, each block's digest, the image's `hc`, the shape, the tier and the proof's size.
///
/// A state proof binds no time, anchor or tip: its segment is the two heights, the two roots,
/// the payouts digest, the fees and the block digests, and the transaction carries no bundle and
/// no signature. One made ahead stays valid for as long as the chain's proved root is the root
/// it starts from.
///
/// `backend` is where the STARK is made (`rand perp prove --cuda`: `Backend::Cuda`, the LDEs and
/// Merkle commits on the GPU). Every check above and below is the same on every backend, and the
/// proof is the same statement at the same shape ([`randprotocol_zkvm::executor::prove_perp_on`]).
#[allow(clippy::too_many_arguments)]
pub async fn prove_state_proof(
    rpc: &RpcClient,
    chain_id: u64,
    image: &Path,
    job: &ProveJob,
    tier: Option<u8>,
    profile: FriProfile,
    canonical: Option<bool>,
    ahead: bool,
    backend: Backend,
) -> Result<(Transaction, u8, usize)> {
    let state = PerpsState::fetch(rpc).await?;
    let canonical = proves_canonical(canonical, &state);
    // CON-601: a chain pinning its state-proof keys admits their shapes only — the canonical ones.
    if !state.state_proof_keys.is_empty() && !canonical {
        bail!(
            "this chain pins its state-proof keys (rand_getPerps.state_proof_keys, {} shapes): only the canonical shape is admitted; drop --smallest",
            state.state_proof_keys.len()
        );
    }
    job.check_for(state.sparse_windows)?;
    let executor = ZkExecutor::new(profile);
    let (segment, r_from, r_to) = job_segment(job, &executor);
    if job.from_height != state.proved_height && !(ahead && job.from_height > state.proved_height) {
        bail!(
            "the job starts at height {}; the chain's proved_height is {}",
            job.from_height,
            state.proved_height
        );
    }
    if job.from_height == state.proved_height && r_from != state.proved_root {
        bail!(
            "the job's R_from {} is not the chain's proved_root {}",
            randprotocol_core::notes::word8_to_hex(&r_from),
            randprotocol_core::notes::word8_to_hex(&state.proved_root)
        );
    }
    let n_blocks = job.blocks.len() as u64;
    check_window(job, &state)?;
    for (b, block) in job.blocks.iter().enumerate() {
        let served = rpc.get_perp_inputs(block.height).await?.ok_or_else(|| {
            anyhow!(
                "block {}: the node serves no perp inputs for it",
                block.height
            )
        })?;
        let digest = word8_of(&served["digest"], "rand_getPerpInputs.digest")?;
        if segment[32 + 8 * b..40 + 8 * b] != digest {
            bail!(
                "block {}: the job's words digest differently from the chain's recorded D_h",
                block.height
            );
        }
    }
    if let Some(t) = tier {
        if !TIERS.contains(&usize::from(t)) || t > state.max_tier {
            bail!(
                "--tier {t}: one of {TIERS:?}, at most the chain's max_tier {}",
                state.max_tier
            );
        }
    }
    let bytes = std::fs::read(image)
        .with_context(|| format!("reading the engine image {}", image.display()))?;
    let program = randprotocol_zkvm::codec::program_from_bytes(&bytes)
        .map_err(|e| anyhow!("{} is not a program image: {e}", image.display()))?;
    // Engine v2 fork: the image is held to the hc the chain verifies this window against.
    check_image_hc(&program, &state.hc_for(job.to_height))?;
    let mut witness = job_witness(job);
    let tier = if canonical {
        if tier.is_some_and(|t| t != state.max_tier) {
            bail!("--tier {}: the canonical shape proves at the chain's max_tier {}", tier.unwrap_or(0), state.max_tier);
        }
        pad_witness_canonical(&mut witness, state.max_tier)?;
        Some(state.max_tier)
    } else {
        tier
    };
    // A dry run first: seconds against a proof's minutes, and the engine's own verdict on the
    // window before anything is spent on it.
    let exec = randprotocol_zkvm::emulator::execute(
        &program,
        &witness,
        &segment,
        Tier(*TIERS.last().unwrap()).max_cycles(),
    )
    .map_err(|e| anyhow!("the engine does not run over this window: {e:?}"))?;
    if exec.outputs[0] != randprotocol_core::ledger::perps::PERP_VERSION
        || u64::from(exec.outputs[1]) != n_blocks
    {
        bail!(
            "the engine refused this window (outputs {:?})",
            exec.outputs
        );
    }
    eprintln!(
        "dry run: {} cycles, outputs {:?}",
        exec.cycles(),
        exec.outputs
    );
    drop(exec);
    // M2: the tier the run needs, from the dry run's workload (the prover's own choice), held to
    // the chain's max_tier before minutes are spent proving a window the chain would refuse.
    let needed = randprotocol_zkvm::executor::dry_run_call(&program, &witness, &segment)
        .map_err(|e| anyhow!("sizing the window: {e}"))?
        .tier;
    let tier = pick_tier(tier, needed, state.max_tier)?;
    let started = Instant::now();
    let profiling = crate::stage_profile::start();
    let (proof, _, proved_tier) =
        randprotocol_zkvm::executor::prove_perp_on(profile, &program, &witness, &segment, Some(tier), backend)
            .map_err(|e| anyhow!("proving the window: {e}"))?;
    let secs = started.elapsed().as_secs_f64();
    eprintln!(
        "proved {}..={} at tier {proved_tier} on {backend:?}: {} bytes in {secs:.1} s",
        job.from_height + 1,
        job.to_height,
        proof.len()
    );
    if let Some(p) = profiling {
        eprint!("{}", p.report());
    }
    if proved_tier > state.max_tier {
        bail!(
            "the proof is tier {proved_tier}, over this chain's max_tier {}: nothing submitted",
            state.max_tier
        );
    }
    if !state.state_proof_keys.is_empty() {
        let shape = randprotocol_zkvm::executor::proof_shape(&proof).ok_or_else(|| anyhow!("the proof's header does not decode"))?;
        if !state.state_proof_keys.contains(&shape) {
            bail!("the proof declares {shape:?}, none of the chain's pinned state-proof key shapes: nothing submitted");
        }
    }
    let proof_bytes = proof.len();
    wallet::check_proof_size(proof_bytes, wallet::proof_cap(rpc.limits().await?.as_ref()))?;
    let action = Action::PerpStateProof {
        from_height: job.from_height,
        to_height: job.to_height,
        new_root: r_to,
        payouts: job.payouts.clone(),
        fees: job.fees,
        proof,
    };
    Ok((Transaction { chain_id, bundle: None, action }, proved_tier, proof_bytes))
}

/// Write `tx` — a state proof made ahead by [`prove_state_proof`] — to `path` as one line of hex,
/// the bytes `rand_sendTransaction` takes. Refused when `path` exists: a proof is minutes of
/// work and is never overwritten.
pub fn write_state_proof_tx(path: &Path, tx: &Transaction) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {} (--out never overwrites a file)", path.display()))?;
    file.write_all(hex::encode(tx.encode()).as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// Read a file [`write_state_proof_tx`] wrote; anything but a bundle-less `PerpStateProof`
/// transaction is refused.
pub fn read_state_proof_tx(path: &Path) -> Result<Transaction> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes = hex::decode(text.trim()).map_err(|e| anyhow!("{} is not hex: {e}", path.display()))?;
    let tx = Transaction::decode(&bytes).map_err(|e| anyhow!("{} does not decode as a transaction: {e}", path.display()))?;
    if tx.bundle.is_some() || !matches!(tx.action, Action::PerpStateProof { .. }) {
        bail!("{} is not a perp state proof", path.display());
    }
    Ok(tx)
}

/// `rand perp verify-proof`: verify a state proof `rand perp prove --out` wrote, here, the way a
/// node verifies it — against the job it was proved from and under the chain's pinned keys —
/// without submitting anything. A check of a proof made on another backend (`--cuda`) or another
/// machine before it is sent; it needs only the job, the file, the key files and an RPC.
///
/// The transaction's heights, payouts, fees and new root must be the job's; the segment is the
/// job's ([`job_segment`]: `R_from` from its `state_before`, each `D_h` from its blocks — the
/// same words `rand perp prove` checked against `rand_getPerpInputs`). Then the ledger's own
/// steps, through the node's executor ([`ZkExecutor`]): under the chain's engine program-height
/// pin, the header's shape (`perp_proof_admissible`); under its `state_proof_keys`, the declared
/// shape must be pinned, every pinned key file in `key_dir` must have its pinned SHA-256 and
/// install (`install_perp_vk`), and the STARK is verified under the installed key only — no key
/// is built, as on a node; then `verify_perp` and the engine's two output words (its version and
/// the window's block count). Returns the shape the proof declares.
pub async fn verify_state_proof_tx(
    rpc: &RpcClient,
    tx: &Transaction,
    job: &ProveJob,
    key_dir: &Path,
    profile: FriProfile,
) -> Result<randprotocol_core::confidential::ProofShape> {
    let Action::PerpStateProof { from_height, to_height, new_root, payouts, fees, proof } = &tx.action else {
        bail!("not a perp state proof");
    };
    if (*from_height, *to_height) != (job.from_height, job.to_height) {
        bail!("the proof is for {from_height}..{to_height}; the job is {}..{}", job.from_height, job.to_height);
    }
    if payouts != &job.payouts || *fees != job.fees {
        bail!("the proof's payouts or fees are not the job's");
    }
    let v = rpc.get_perps().await?;
    let state = PerpsState::from_json(&v)?;
    let pins: Vec<randprotocol_core::ledger::perps::StateProofKeyPin> = match v["state_proof_keys"].as_array() {
        Some(a) => a
            .iter()
            .map(|k| serde_json::from_value(k.clone()).map_err(|e| anyhow!("rand_getPerps.state_proof_keys: {e}")))
            .collect::<Result<_>>()?,
        None => Vec::new(),
    };
    let executor = ZkExecutor::new(profile);
    let (segment, _, r_to) = job_segment(job, &executor);
    if &r_to != new_root {
        bail!("the proof's new root is not the job's R_to");
    }
    let shape = executor.perp_proof_shape(proof).ok_or_else(|| anyhow!("the proof's header does not decode"))?;
    // Engine v2 fork: a window is verified against the image pinned for its end, as a node does
    // (`ledger::perps::engine_for_window`): V2's hc and program height from the fork height on.
    let (engine_hc, engine_plh) = (state.hc_for(*to_height), state.program_log_height_for(*to_height));
    executor.set_perp_config(state.max_tier, engine_plh);
    if !executor.perp_proof_admissible(proof, &engine_hc, state.max_tier, &segment, engine_plh) {
        bail!("refused before any key: the header ({shape:?}) or the segment digest is not what this chain admits");
    }
    if !pins.is_empty() {
        if !pins.iter().any(|p| p.admits(&shape)) {
            bail!("the proof declares {shape:?}, none of the chain's {} pinned state-proof key shapes", pins.len());
        }
        executor.set_perp_pinned_keys(&pins.iter().map(|p| (p.shape(), p.sha256)).collect::<Vec<_>>());
        for pin in &pins {
            let path = key_dir.join(randprotocol_zkvm::executor::perp_vk::file_name(profile, &pin.shape()));
            let bytes = std::fs::read(&path).with_context(|| format!("reading the pinned key {} (--keys-dir)", path.display()))?;
            let got = randprotocol_zkvm::executor::perp_vk::digest(&bytes);
            if got != pin.sha256_hex() {
                bail!("{} has sha256 {got}, not the {} the chain pins", path.display(), pin.sha256_hex());
            }
            executor.install_perp_vk(&bytes).map_err(|e| anyhow!("{}: {e}", path.display()))?;
        }
    }
    let started = Instant::now();
    let outcome = executor
        .verify_perp(&engine_hc, state.max_tier, &segment, proof)
        .map_err(|e| anyhow!("the STARK does not verify: {e}"))?;
    let n_blocks = job.blocks.len() as u64;
    if outcome.outputs[0] != randprotocol_core::ledger::perps::PERP_VERSION || u64::from(outcome.outputs[1]) != n_blocks {
        bail!("the engine's outputs {:?} are not version {} over {n_blocks} blocks", &outcome.outputs[..2], randprotocol_core::ledger::perps::PERP_VERSION);
    }
    eprintln!(
        "verified in {:.2} s under {}",
        started.elapsed().as_secs_f64(),
        if pins.is_empty() { "a key built here (this chain pins none)".to_string() } else { format!("the pinned key for {shape:?}") }
    );
    Ok(shape)
}

/// `rand perp submit-proof`: submit a state proof made ahead, waiting for it to commit with
/// `wait`. Refused, with nothing sent, when it is for another chain or when the chain's
/// `proved_height` is not the proof's `from_height` — the ledger takes windows in order only, so
/// the window before must commit first (and a window already proved is not sent again).
pub async fn submit_state_proof_tx(rpc: &RpcClient, chain_id: u64, tx: Transaction, wait: bool) -> Result<Hash> {
    let Action::PerpStateProof { from_height, to_height, .. } = &tx.action else {
        bail!("not a perp state proof");
    };
    let (from, to) = (*from_height, *to_height);
    if tx.chain_id != chain_id {
        bail!("the proof is for chain {}; this node is on chain {chain_id}", tx.chain_id);
    }
    let proved = PerpsState::fetch(rpc).await?.proved_height;
    if proved != from {
        bail!(
            "the proof covers {}..={to}; the chain's proved_height is {proved}: {}",
            from.saturating_add(1),
            if proved > from { "this window is already proved" } else { "an earlier window has not committed yet" }
        );
    }
    submit_perp_signed(rpc, chain_id, tx.action, wait).await
}

/// The window rules of the chain for `job`, before anything is proved: on a dense chain at most
/// `max_window_blocks` heights; under `sparse_windows` (PERP-101) a span of at most
/// `max_window_heights`, at most `max_window_blocks` blocks, and exactly the chain's recorded
/// heights inside the span (`rand_getPerps.pending_heights`) — the ledger builds the segment
/// from every one of them, so a job that skips one would prove a segment the chain never builds.
pub fn check_window(job: &ProveJob, state: &PerpsState) -> Result<()> {
    let span = job.to_height - job.from_height;
    let n_blocks = job.blocks.len() as u64;
    if !state.sparse_windows {
        if span > state.max_window_blocks {
            bail!(
                "the job covers {span} blocks; this chain's max_window_blocks is {}",
                state.max_window_blocks
            );
        }
        return Ok(());
    }
    if span > state.max_window_heights {
        bail!(
            "the job spans {span} heights; this chain's max_window_heights is {}",
            state.max_window_heights
        );
    }
    if n_blocks > state.max_window_blocks {
        bail!(
            "the job runs {n_blocks} blocks; this chain's max_window_blocks is {}",
            state.max_window_blocks
        );
    }
    let recorded: Vec<u64> = state
        .pending_heights
        .iter()
        .copied()
        .filter(|h| *h > job.from_height && *h <= job.to_height)
        .collect();
    let heights: Vec<u64> = job.blocks.iter().map(|b| b.height).collect();
    if heights != recorded {
        bail!(
            "the job's heights {heights:?} are not the chain's recorded heights {recorded:?} inside {}..={}",
            job.from_height + 1,
            job.to_height
        );
    }
    Ok(())
}

/// The heights the next sparse window runs over (PERP-101), from `rand_getPerps`: the recorded
/// heights after `proved_height`, ascending, taken while each stays within `max_window_heights`
/// of `proved_height` and at most `max_window_blocks` (and `cap`, a prover's own limit, when
/// smaller) of them. The window's `to_height` is the last one. Empty when nothing is recorded
/// in reach. On a dense chain, the consecutive heights from `proved_height + 1`.
pub fn next_window_heights(state: &PerpsState, cap: Option<u64>) -> Vec<u64> {
    let blocks = cap.map_or(state.max_window_blocks, |c| c.min(state.max_window_blocks)).max(1);
    let reach = if state.sparse_windows { state.max_window_heights } else { blocks };
    let mut out = Vec::new();
    let mut want = state.proved_height + 1;
    for &h in state.pending_heights.iter().filter(|h| **h > state.proved_height) {
        if h - state.proved_height > reach || out.len() as u64 >= blocks {
            break;
        }
        if !state.sparse_windows && h != want {
            break;
        }
        out.push(h);
        want = h + 1;
    }
    out
}

/// The tier `rand perp prove` proves at: `--tier` when given, else `needed`, the smallest tier
/// the dry run fits. Refused, before anything is proved, when that is below `needed` (the run
/// does not fit it) or above the chain's `max_tier` (the chain would refuse the proof).
pub fn pick_tier(explicit: Option<u8>, needed: u8, max_tier: u8) -> Result<u8> {
    let tier = explicit.unwrap_or(needed);
    if tier < needed {
        bail!("--tier {tier}: the window needs tier {needed}");
    }
    if tier > max_tier {
        bail!(
            "the window needs tier {tier}, over this chain's max_tier {max_tier}: nothing proved \
             (prove a shorter window)"
        );
    }
    Ok(tier)
}

/// `rand perp genesis-root`: the engine state root of `words` (`perp_digest(STATE, words)`), the
/// genesis `perps.genesis_root` for a state `perp-prover genesis-state` wrote.
pub fn genesis_root(words: &[u32]) -> Word8 {
    perp_digest(&ZkExecutor::new(FriProfile::Test), domain::STATE, words)
}

/// A JSON array of u32 words from `path`.
pub fn read_words(path: &Path) -> Result<Vec<u32>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("{} is not a JSON array of u32 words", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rpc::{rpc_fn, Reply};
    use randprotocol_core::ledger::perps::{
        account_id, domain, payouts_digest, perp_digest, state_proof_segment, PerpOrderBody,
        PerpPrice, PERP_FROM,
    };
    use randprotocol_core::notes::{word8_from_hex, word8_to_hex, EnvelopeFormat};
    use randprotocol_core::{Signature, Transaction};
    use randprotocol_zkvm::executor::ZkExecutor;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn hasher() -> ZkExecutor {
        ZkExecutor::new(FriProfile::Test)
    }

    /// A window from proved height 5 over blocks 6 and 7, with one payout — the shape
    /// `perp-prover`'s `build_job` writes.
    fn job() -> ProveJob {
        ProveJob {
            from_height: 5,
            to_height: 7,
            state_before: vec![1, 2, 3, 4, 5],
            state_after: vec![1, 2, 3, 4, 6, 7],
            blocks: vec![
                JobBlock {
                    height: 6,
                    words: vec![5, 6, 0, 0, 0, 0, 0, 0, 0],
                },
                JobBlock {
                    height: 7,
                    words: vec![5, 7, 0, 9, 0, 0, 0, 0, 0, 1, 7, 0],
                },
            ],
            payouts: vec![PerpPayout {
                request: [3; 8],
                amount: 42,
            }],
            fees: 11,
        }
    }

    #[test]
    fn a_jobs_payouts_may_be_in_any_order_but_name_a_request_once() {
        let mut j = job();
        j.payouts = vec![
            PerpPayout {
                request: [5; 8],
                amount: 1,
            },
            PerpPayout {
                request: [3; 8],
                amount: 2,
            },
        ];
        j.check()
            .expect("descending request ids are the engine's order");
        j.payouts.push(PerpPayout {
            request: [5; 8],
            amount: 1,
        });
        let e = j.check().unwrap_err().to_string();
        assert!(e.contains("more than once"), "{e}");
    }

    /// A node serving `job`'s blocks the way `rand_getPerpInputs` does (the digest is the
    /// node's own `perp_digest(BLOCK, words)`), a `rand_getPerps` whose proved root and height
    /// are `root`/`height`, and a flag set if anything is ever submitted.
    async fn node(
        job: &ProveJob,
        root: Word8,
        height: u64,
        bad_digest_at: Option<u64>,
    ) -> (String, Arc<AtomicBool>) {
        let blocks = job.blocks.clone();
        let sent = Arc::new(AtomicBool::new(false));
        let flag = sent.clone();
        let url = rpc_fn(move |method, params| match method {
            "rand_getPerps" => Reply::Ok(json!({
                "enabled": true, "collateral_asset": 0, "max_tier": 20, "max_window_blocks": "64",
                "engine_hc": word8_to_hex(&[9; 8]), "genesis_root": word8_to_hex(&[0; 8]),
                "proved_root": word8_to_hex(&root), "proved_height": height.to_string(),
                "head_height": 9, "pending_heights": [6, 7], "markets": [], "medians": [],
                "accounts": 1, "pending_withdrawals": 1,
            })),
            "rand_getPerpInputs" => {
                let h = params[0].as_u64().unwrap();
                match blocks.iter().find(|b| b.height == h) {
                    Some(b) => {
                        let mut d = perp_digest(&hasher(), domain::BLOCK, &b.words);
                        if bad_digest_at == Some(h) {
                            d[0] ^= 1;
                        }
                        Reply::Ok(
                            json!({ "height": h, "digest": word8_to_hex(&d), "words": b.words }),
                        )
                    }
                    None => Reply::Ok(Value::Null),
                }
            }
            "rand_sendTransaction" => {
                flag.store(true, Ordering::SeqCst);
                Reply::Err(-32000, "not expected")
            }
            _ => Reply::Err(-32601, "unknown method"),
        })
        .await;
        (url, sent)
    }

    fn sparse_state(proved: u64, pending: Vec<u64>) -> PerpsState {
        PerpsState {
            collateral_asset: 0,
            max_tier: 18,
            max_window_blocks: 2,
            engine_hc: [9; 8],
            proved_root: [0; 8],
            proved_height: proved,
            sparse_windows: true,
            max_window_heights: 16,
            engine_program_log_height: 0,
            pending_heights: pending,
            state_proof_keys: Vec::new(),
            engine_v2: None,
            upgraded_height: None,
        }
    }

    /// Engine v2 fork: `perp prove` (with or without `--out` / `--cuda`) and `perp verify-proof`
    /// pick the image by the window's end, as a node does — V1's hc and program height below the
    /// fork height, V2's from it — and a chain without the fork is held to its genesis pin.
    #[test]
    fn the_image_pin_is_chosen_by_the_windows_end() {
        let mut state = sparse_state(0, vec![]);
        state.engine_program_log_height = 13;
        assert_eq!((state.hc_for(5_000_000), state.program_log_height_for(5_000_000)), ([9; 8], 13));
        state.engine_v2 = Some(([7; 8], 1_000_000, 14));
        assert_eq!((state.hc_for(999_999), state.program_log_height_for(999_999)), ([9; 8], 13));
        assert_eq!((state.hc_for(1_000_000), state.program_log_height_for(1_000_000)), ([7; 8], 14));
        // An image for the wrong side of the fork is refused before any proving.
        let program = randprotocol_zkvm::isa::Program::new(0, vec![0x13; 4]);
        let hc = image_hc(&program);
        state.engine_v2 = Some((hc, 1_000_000, 14));
        assert!(check_image_hc(&program, &state.hc_for(1_000_000)).is_ok());
        assert!(check_image_hc(&program, &state.hc_for(999_999)).is_err());
    }

    /// CON-60 (round 5 ruling): `rand_getPerps.engine_program_log_height` decodes (absent, `null`
    /// and 0 are unpinned), and `rand perp prove` proves at the canonical shape by default only on
    /// a pinned chain — the smallest shape on chain 21 — while `--canonical` / `--smallest` force
    /// either.
    #[test]
    fn the_canonical_shape_is_the_default_only_on_a_pinned_chain() {
        let mut v = json!({
            "enabled": true, "collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64,
            "engine_hc": word8_to_hex(&[9; 8]), "proved_root": word8_to_hex(&[0; 8]),
            "proved_height": 5,
        });
        let absent = PerpsState::from_json(&v).unwrap();
        v["engine_program_log_height"] = Value::Null;
        let null = PerpsState::from_json(&v).unwrap();
        v["engine_program_log_height"] = json!(0);
        let zero = PerpsState::from_json(&v).unwrap();
        for unpinned in [&absent, &null, &zero] {
            assert_eq!(unpinned.engine_program_log_height, 0);
            assert!(!proves_canonical(None, unpinned), "chain 21: the smallest shape by default");
            assert!(proves_canonical(Some(true), unpinned), "--canonical");
            assert!(!proves_canonical(Some(false), unpinned), "--smallest");
        }
        v["engine_program_log_height"] = json!(14);
        let pinned = PerpsState::from_json(&v).unwrap();
        assert_eq!(pinned.engine_program_log_height, 14);
        assert!(proves_canonical(None, &pinned), "chain 22 on: the canonical shape by default");
        assert!(!proves_canonical(Some(false), &pinned), "--smallest");
        assert!(proves_canonical(Some(true), &pinned), "--canonical");
        v["engine_program_log_height"] = json!(300);
        assert!(PerpsState::from_json(&v).is_err(), "past a u8");
    }

    /// PERP-101: `rand_getPerps`' two new fields and its pending heights decode, and a node that
    /// predates them reads as a dense chain.
    #[test]
    fn perps_state_reads_the_sparse_window_fields() {
        let mut v = json!({
            "enabled": true, "collateral_asset": 1, "max_tier": 18, "max_window_blocks": 64,
            "engine_hc": word8_to_hex(&[9; 8]), "proved_root": word8_to_hex(&[0; 8]),
            "proved_height": "5", "pending_heights": [6, "9"],
        });
        let dense = PerpsState::from_json(&v).unwrap();
        assert_eq!((dense.sparse_windows, dense.max_window_heights, dense.pending_heights.clone()), (false, 0, vec![6, 9]));
        v["sparse_windows"] = json!(true);
        v["max_window_heights"] = json!(4096);
        let sparse = PerpsState::from_json(&v).unwrap();
        assert_eq!((sparse.sparse_windows, sparse.max_window_heights), (true, 4096));
    }

    /// PERP-101: the next sparse window takes the recorded heights after the proved height while
    /// they stay within `max_window_heights` of it and `max_window_blocks` of them; a dense
    /// window takes consecutive heights only.
    #[test]
    fn the_next_window_follows_the_chains_recorded_heights() {
        let s = sparse_state(5, vec![6, 9, 21, 40]);
        assert_eq!(next_window_heights(&s, None), vec![6, 9], "two blocks at most");
        let mut wide = s.clone();
        wide.max_window_blocks = 8;
        assert_eq!(next_window_heights(&wide, None), vec![6, 9, 21], "40 is 35 heights on");
        assert_eq!(next_window_heights(&wide, Some(1)), vec![6], "a prover's own cap");
        let mut dense = wide.clone();
        dense.sparse_windows = false;
        dense.max_window_heights = 0;
        dense.pending_heights = vec![6, 7, 8, 10];
        assert_eq!(next_window_heights(&dense, None), vec![6, 7, 8]);
        assert!(next_window_heights(&sparse_state(5, vec![]), None).is_empty());
    }

    /// PERP-101: a sparse job must run exactly the chain's recorded heights inside its span, within
    /// both bounds; a dense job keeps the consecutive-heights rule.
    #[test]
    fn a_sparse_job_must_run_exactly_the_recorded_heights_of_its_span() {
        let mut j = job();
        j.blocks[0].height = 6;
        j.blocks[1].height = 9;
        j.to_height = 9;
        assert!(j.check().unwrap_err().to_string().contains("consecutive"), "dense refuses a gap");
        j.check_for(true).expect("ascending, ending at to");
        check_window(&j, &sparse_state(5, vec![6, 9, 21])).expect("exactly the recorded heights");
        let e = check_window(&j, &sparse_state(5, vec![6, 8, 9])).unwrap_err().to_string();
        assert!(e.contains("recorded heights"), "{e}");
        let mut far = j.clone();
        far.to_height = 22;
        far.blocks[1].height = 22;
        let e = check_window(&far, &sparse_state(5, vec![6, 22])).unwrap_err().to_string();
        assert!(e.contains("max_window_heights"), "{e}");
        let mut many = j.clone();
        many.blocks.insert(1, JobBlock { height: 7, words: vec![] });
        let e = check_window(&many, &sparse_state(5, vec![6, 7, 9])).unwrap_err().to_string();
        assert!(e.contains("max_window_blocks"), "{e}");
        let mut unordered = j.clone();
        unordered.blocks.swap(0, 1);
        assert!(unordered.check_for(true).is_err());
    }

    /// CON-60: the pin `rand perp image-hc` prints is the height the prover declares.
    #[test]
    fn the_engine_program_height_is_the_provers() {
        let program = randprotocol_zkvm::guests::fib(10);
        assert_eq!(
            engine_program_log_height(&program),
            randprotocol_zkvm::tables::program::program_log_height(program.words.len())
        );
    }

    /// CON-60: canonical padding fills the witness to `2^h − 1` words, whose input height is the
    /// canonical one, and refuses a longer witness.
    #[test]
    fn canonical_padding_reaches_the_canonical_input_height() {
        let mut w = job_witness(&job());
        let n = w.len();
        pad_witness_canonical(&mut w, 18).unwrap();
        assert_eq!(w.len(), 65_535);
        assert_eq!(&w[n..n + 3], &[0, 0, 0]);
        assert_eq!(randprotocol_zkvm::tables::input::input_log_height(w.len()), canonical_input_log_height(18));
        assert_eq!(randprotocol_zkvm::tables::input::input_log_height(canonical_witness_words(16)), canonical_input_log_height(16));
        let mut long = vec![1u32; 70_000];
        assert!(pad_witness_canonical(&mut long, 18).unwrap_err().to_string().contains("shorter window"));
        // The public heights the ledger rule restates are the zkVM's.
        for n in 1..=64usize {
            assert_eq!(segment_public_log_height(32 + 8 * n), randprotocol_zkvm::tables::public::public_log_height(32 + 8 * n));
        }
    }

    /// M2: the tier is the dry run's unless `--tier` raises it, and a window that needs more than
    /// the chain's `max_tier` is refused before proving.
    #[test]
    fn the_tier_comes_from_the_dry_run_and_is_held_to_max_tier() {
        assert_eq!(pick_tier(None, 14, 16).unwrap(), 14);
        assert_eq!(pick_tier(Some(16), 14, 16).unwrap(), 16);
        assert!(pick_tier(Some(12), 14, 16)
            .unwrap_err()
            .to_string()
            .contains("needs tier 14"));
        let e = pick_tier(None, 18, 16).unwrap_err().to_string();
        assert!(
            e.contains("max_tier 16") && e.contains("nothing proved"),
            "{e}"
        );
    }

    #[test]
    fn sign_perp_signs_exactly_the_perp_sign_message() {
        let kp = Keypair::generate();
        let account = account_id(kp.public_key());
        let body = PerpOrderBody {
            nonce: 3,
            market: 0,
            side: 1,
            kind: 0,
            tif: 0,
            reduce_only: false,
            price: 100,
            size: 2,
        };
        let unsigned = Action::PerpOrder {
            account,
            body,
            signature: Signature::empty(),
        };
        let d = BindingDomain::ChainId;
        let signed = sign_perp(&d, 7, &kp, unsigned.clone());
        assert_eq!(
            signed.perp_unsigned(),
            unsigned.perp_unsigned(),
            "only the signature is filled in"
        );
        let Action::PerpOrder { signature, .. } = &signed else {
            panic!("still an order")
        };
        let msg = Transaction::perp_sign_message(&d, 7, &signed).unwrap();
        assert!(
            kp.public_key().verify(msg.as_bytes(), signature),
            "verifies as the ledger checks it"
        );
        // BIND-1: on a chain whose genesis binds its hash the signature is over that domain, and
        // a chain-id signature is not one there.
        let g = BindingDomain::Genesis(Hash([0x5a; 32]));
        let bound = sign_perp(&g, 7, &kp, unsigned.clone());
        let Action::PerpOrder {
            signature: bound_sig,
            ..
        } = &bound
        else {
            panic!("still an order")
        };
        let bound_msg = Transaction::perp_sign_message(&g, 7, &bound).unwrap();
        assert!(kp.public_key().verify(bound_msg.as_bytes(), bound_sig));
        assert!(
            !kp.public_key().verify(bound_msg.as_bytes(), signature),
            "a domain-0 signature does not verify under domain 1"
        );
        // The two unsigned perp actions come back exactly as they went in.
        let deposit = Action::PerpDeposit {
            trading_key: kp.public_key().clone(),
        };
        assert_eq!(sign_perp(&d, 7, &kp, deposit.clone()), deposit);
        let proof = Action::PerpStateProof {
            from_height: 1,
            to_height: 2,
            new_root: [5; 8],
            payouts: vec![PerpPayout {
                request: [1; 8],
                amount: 2,
            }],
            fees: 3,
            proof: vec![1, 2, 3],
        };
        assert_eq!(sign_perp(&d, 7, &kp, proof.clone()), proof);
        let other = Transaction::perp_sign_message(&d, 8, &signed).unwrap();
        assert!(
            !kp.public_key().verify(other.as_bytes(), signature),
            "bound to the chain"
        );
    }

    #[tokio::test]
    async fn job_segment_recomputes_the_digests_the_node_serves() {
        let job = job();
        let h = hasher();
        let (segment, r_from, r_to) = job_segment(&job, &h);
        assert_eq!(r_from, perp_digest(&h, domain::STATE, &job.state_before));
        assert_eq!(r_to, perp_digest(&h, domain::STATE, &job.state_after));
        let (url, _) = node(&job, r_from, 5, None).await;
        let rpc = RpcClient::new(url);
        let mut served = Vec::new();
        for (b, block) in job.blocks.iter().enumerate() {
            let v = rpc.get_perp_inputs(block.height).await.unwrap().unwrap();
            let d = word8_from_hex(v["digest"].as_str().unwrap()).unwrap();
            assert_eq!(
                segment[32 + 8 * b..40 + 8 * b],
                d,
                "D_{} as the node records it",
                block.height
            );
            served.push(d);
        }
        let expected = state_proof_segment(
            5,
            7,
            &r_from,
            &r_to,
            &payouts_digest(&h, &job.payouts),
            11,
            &served,
        );
        assert_eq!(segment, expected, "the ledger's segment, word for word");
    }

    #[test]
    fn the_witness_is_the_guests_private_layout() {
        let job = job();
        let w = job_witness(&job);
        let mut expected = vec![5, 1, 2, 3, 4, 5, 2, 9];
        expected.extend_from_slice(&job.blocks[0].words);
        expected.push(12);
        expected.extend_from_slice(&job.blocks[1].words);
        assert_eq!(w, expected);
    }

    #[tokio::test]
    async fn a_proof_from_another_root_is_refused_before_any_proving() {
        let job = job();
        let (url, sent) = node(&job, [0xdead; 8], 5, None).await;
        // The image does not exist: a refusal that got as far as reading it would say so.
        let image = Path::new("/nonexistent/perp-engine.image.bin");
        let e = prove_and_submit_state_proof(
            &RpcClient::new(url),
            1,
            image,
            &job,
            None,
            FriProfile::Test,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("proved_root"), "{e:#}");
        assert!(!sent.load(Ordering::SeqCst), "nothing submitted");
    }

    fn tiny_program() -> randprotocol_zkvm::isa::Program {
        randprotocol_zkvm::isa::Program::new(0, vec![0x13, 0x13, 0x13, 0x13, 0x13])
    }

    #[test]
    fn an_image_hc_is_compared_in_the_chains_hex_format() {
        let p = tiny_program();
        let hc = image_hc(&p);
        check_image_hc(&p, &hc).unwrap();
        let e = check_image_hc(&p, &[9; 8]).unwrap_err().to_string();
        assert!(
            e.contains(&word8_to_hex(&hc))
                && e.contains(&word8_to_hex(&[9; 8]))
                && e.contains("engine_hc"),
            "{e}"
        );
        // The same words in the other byte order are a different hc.
        let swapped: Word8 = hc.map(u32::swap_bytes);
        assert_ne!(hc, swapped);
        assert!(check_image_hc(&p, &swapped).is_err());
    }

    /// The chain's engine_hc ([9; 8] in the test node) is not the image's: refused after
    /// the cheap chain checks and before the dry run or any proving.
    #[tokio::test]
    async fn an_image_of_another_engine_is_refused_before_proving() {
        let job = job();
        let r_from = perp_digest(&hasher(), domain::STATE, &job.state_before);
        let (url, sent) = node(&job, r_from, 5, None).await;
        let dir = std::env::temp_dir().join(format!("rand-perp-hc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("engine.image.bin");
        std::fs::write(
            &image,
            randprotocol_zkvm::codec::program_to_bytes(&tiny_program()),
        )
        .unwrap();
        let e = prove_and_submit_state_proof(
            &RpcClient::new(url),
            1,
            &image,
            &job,
            None,
            FriProfile::Test,
            true,
            true,
        )
        .await
        .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        let e = format!("{e:#}");
        assert!(e.contains("is not the chain's engine_hc"), "{e}");
        assert!(!e.contains("dry run") && !e.contains("does not run"), "{e}");
        assert!(!sent.load(Ordering::SeqCst), "nothing submitted");
    }

    #[tokio::test]
    async fn a_window_from_another_height_or_over_other_inputs_is_refused() {
        let job = job();
        let r_from = perp_digest(&hasher(), domain::STATE, &job.state_before);
        let image = Path::new("/nonexistent/perp-engine.image.bin");
        let (url, _) = node(&job, r_from, 4, None).await;
        let e = prove_and_submit_state_proof(
            &RpcClient::new(url),
            1,
            image,
            &job,
            None,
            FriProfile::Test,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("proved_height"), "{e:#}");
        let (url, sent) = node(&job, r_from, 5, Some(7)).await;
        let e = prove_and_submit_state_proof(
            &RpcClient::new(url),
            1,
            image,
            &job,
            None,
            FriProfile::Test,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("block 7"), "{e:#}");
        assert!(!sent.load(Ordering::SeqCst));
        // With every check passing, the next failure is the image itself.
        let (url, _) = node(&job, r_from, 5, None).await;
        let e = prove_and_submit_state_proof(
            &RpcClient::new(url),
            1,
            image,
            &job,
            None,
            FriProfile::Test,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("perp-engine.image.bin"), "{e:#}");
    }

    /// `rand perp prove --out`: a job past the proved height is taken (its `R_from` is a root
    /// the chain has not reached, so it is not compared), every other check still refuses, and a
    /// job at the proved height is held to the proved root as ever.
    #[tokio::test]
    async fn a_job_ahead_of_the_proved_height_is_proved_only_when_asked() {
        let job = job();
        let image = Path::new("/nonexistent/perp-engine.image.bin");
        let ahead = |url: String, ahead: bool| {
            let job = job.clone();
            async move {
                let e = prove_state_proof(&RpcClient::new(url), 1, image, &job, None, FriProfile::Test, Some(false), ahead, Backend::Cpu)
                    .await
                    .unwrap_err();
                format!("{e:#}")
            }
        };
        // The chain is at 4 with some other root; the job starts at 5.
        let (url, _) = node(&job, [0xdead; 8], 4, None).await;
        assert!(ahead(url.clone(), false).await.contains("proved_height"));
        let e = ahead(url, true).await;
        assert!(e.contains("perp-engine.image.bin"), "every chain check passed, the image is next: {e}");
        // The digests are still the chain's.
        let (url, _) = node(&job, [0xdead; 8], 4, Some(7)).await;
        assert!(ahead(url, true).await.contains("block 7"));
        // At the proved height the root is compared; below it the window is already proved.
        let (url, _) = node(&job, [0xdead; 8], 5, None).await;
        assert!(ahead(url, true).await.contains("proved_root"));
        let (url, sent) = node(&job, [0xdead; 8], 6, None).await;
        assert!(ahead(url, true).await.contains("proved_height"));
        assert!(!sent.load(Ordering::SeqCst), "nothing is ever submitted");
    }

    fn proof_tx(chain_id: u64) -> Transaction {
        let action = Action::PerpStateProof {
            from_height: 5,
            to_height: 7,
            new_root: [5; 8],
            payouts: vec![PerpPayout { request: [1; 8], amount: 2 }],
            fees: 3,
            proof: vec![1, 2, 3],
        };
        Transaction { chain_id, bundle: None, action }
    }

    #[test]
    fn a_proof_file_round_trips_and_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("rand-perp-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("proof.tx");
        let tx = proof_tx(22);
        write_state_proof_tx(&path, &tx).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", hex::encode(tx.encode())));
        assert_eq!(read_state_proof_tx(&path).unwrap(), tx);
        let e = write_state_proof_tx(&path, &tx).unwrap_err();
        assert!(format!("{e:#}").contains("never overwrites"), "{e:#}");
        // A truncated file, and a transaction that is no state proof.
        let cut = dir.join("cut.tx");
        std::fs::write(&cut, &hex::encode(tx.encode())[..40]).unwrap();
        assert!(read_state_proof_tx(&cut).is_err());
        let other = dir.join("other.tx");
        let deposit = Transaction { chain_id: 22, bundle: None, action: Action::None };
        std::fs::write(&other, hex::encode(deposit.encode())).unwrap();
        let e = read_state_proof_tx(&other).unwrap_err();
        assert!(e.to_string().contains("not a perp state proof"), "{e:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `rand perp submit-proof` sends only the window the chain is waiting for.
    #[tokio::test]
    async fn a_proof_made_ahead_is_submitted_only_at_its_from_height() {
        let job = job();
        let (url, sent) = node(&job, [0; 8], 4, None).await;
        let e = submit_state_proof_tx(&RpcClient::new(url.clone()), 1, proof_tx(1), true).await.unwrap_err();
        assert!(e.to_string().contains("an earlier window has not committed yet"), "{e:#}");
        let e = submit_state_proof_tx(&RpcClient::new(url), 2, proof_tx(1), true).await.unwrap_err();
        assert!(e.to_string().contains("for chain 1"), "{e:#}");
        assert!(!sent.load(Ordering::SeqCst));
        let (url, sent) = node(&job, [0; 8], 7, None).await;
        let e = submit_state_proof_tx(&RpcClient::new(url), 1, proof_tx(1), true).await.unwrap_err();
        assert!(e.to_string().contains("already proved"), "{e:#}");
        assert!(!sent.load(Ordering::SeqCst));
        // At the proof's from_height it goes to the node (which, here, refuses everything).
        let (url, sent) = node(&job, [0; 8], 5, None).await;
        assert!(submit_state_proof_tx(&RpcClient::new(url), 1, proof_tx(1), true).await.is_err());
        assert!(sent.load(Ordering::SeqCst), "submitted");
    }

    #[test]
    fn a_job_in_the_provers_format_round_trips() {
        let text = r#"{"from_height":5,"to_height":7,"state_before":[1,2,3,4,5],"state_after":[1,2,3,4,6,7],
            "blocks":[{"height":6,"words":[5,6,0,0,0,0,0,0,0]},{"height":7,"words":[5,7,0,9,0,0,0,0,0,1,7,0]}],
            "payouts":[{"request":"0300000003000000030000000300000003000000030000000300000003000000","amount":42}],
            "fees":11}"#;
        let parsed: ProveJob = serde_json::from_str(text).unwrap();
        assert_eq!(parsed, job());
        let back = serde_json::to_value(&parsed).unwrap();
        assert_eq!(
            back,
            serde_json::from_str::<Value>(text).unwrap(),
            "serialized exactly as the prover writes it"
        );
    }

    #[test]
    fn the_next_nonce_is_one_past_the_high_water_mark() {
        assert_eq!(next_nonce(None), 1);
        let a: PerpAccountJson = serde_json::from_value(json!({
            "account": word8_to_hex(&[1; 8]), "trading_key": "00", "nonce_high": 7, "used": "1", "withdrawals": []
        }))
        .unwrap();
        assert_eq!(next_nonce(Some(&a)), 8);
        let s: PerpAccountJson = serde_json::from_value(json!({
            "account": word8_to_hex(&[1; 8]), "trading_key": "00", "nonce_high": "9", "used": "1", "withdrawals": []
        }))
        .unwrap();
        assert_eq!(next_nonce(Some(&s)), 10, "a decimal string too");
    }

    #[test]
    fn order_bodies_take_the_ledgers_codes_and_price_rules() {
        let b = order_body(4, 1, "sell", "limit", "post", true, Some(250), 3).unwrap();
        assert_eq!(
            b,
            PerpOrderBody {
                nonce: 4,
                market: 1,
                side: 1,
                kind: 0,
                tif: 2,
                reduce_only: true,
                price: 250,
                size: 3
            }
        );
        let m = order_body(5, 0, "buy", "market", "ioc", false, None, 1).unwrap();
        assert_eq!(
            (m.side, m.kind, m.tif, m.price),
            (0, 1, 1, 0),
            "a market order's price is 0"
        );
        assert!(
            order_body(1, 0, "buy", "limit", "gtc", false, None, 1).is_err(),
            "a limit order needs a price"
        );
        assert!(
            order_body(1, 0, "buy", "market", "gtc", false, Some(5), 1).is_err(),
            "a market order takes none"
        );
        assert!(order_body(1, 0, "long", "limit", "gtc", false, Some(5), 1).is_err());
        assert!(order_body(1, 0, "buy", "limit", "gtc", false, Some(5), 0).is_err());
    }

    #[test]
    fn prices_parse_sorted_and_refuse_duplicates_and_junk() {
        assert_eq!(
            parse_prices("1=200, 0=100").unwrap(),
            vec![
                PerpPrice {
                    market: 0,
                    price: 100
                },
                PerpPrice {
                    market: 1,
                    price: 200
                }
            ]
        );
        assert!(parse_prices("0=1,0=2").is_err());
        assert!(parse_prices("0=0").is_err());
        assert!(parse_prices("0").is_err());
        assert!(parse_prices("").is_err());
    }

    /// The withdrawal's note is the one the ledger computes at payout
    /// (`note_commitment(recipient.pk, PERP_FROM, amount, asset, time, r)`), and the envelope the
    /// request carries is emitted beside it — so the wallet's ordinary scan (`classify`, the
    /// trial-decryption every leaf goes through) finds it as received.
    #[test]
    fn a_paid_withdrawal_is_found_by_the_ordinary_scan() {
        let w = Wallet::generate();
        let kp = Keypair::generate();
        let (action, note) = withdraw_action(
            &w,
            &kp,
            &BindingDomain::ChainId,
            7,
            4,
            1_500,
            0,
            33,
            EnvelopeFormat::Legacy,
        )
        .unwrap();
        let Action::PerpWithdraw {
            account,
            nonce,
            amount,
            recipient,
            r,
            time,
            envelope,
            signature,
        } = &action
        else {
            panic!("a withdrawal")
        };
        assert_eq!(
            (*account, *nonce, *amount, *time, &recipient.pk),
            (account_id(kp.public_key()), 4, 1_500, 33, &w.address.pk)
        );
        let msg = Transaction::perp_sign_message(&BindingDomain::ChainId, 7, &action).unwrap();
        assert!(kp.public_key().verify(msg.as_bytes(), signature));
        let cm = hasher().note_commitment(&recipient.pk, &PERP_FROM, *amount, 0, *time, r);
        assert_eq!(cm, note.commitment());
        match crate::wallet::classify(&w, cm, envelope) {
            crate::wallet::Found::Received(n, _) => {
                assert_eq!((n.amount, n.from, n.r), (1_500, PERP_FROM, *r))
            }
            other => panic!("not found: {other:?}"),
        }
    }
}
