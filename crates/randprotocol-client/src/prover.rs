//! Delegated proving, the wallet's side (`docs/superpowers/specs/2026-09-28-delegated-proving-design.md`):
//! the pairing this wallet keeps with one prover (`<key>.prover.json`), and [`RemoteProver`], which
//! seals a bundle's witness to that prover, polls for the sealed reply, opens it and checks it —
//! the digest this wallet built, the chain's proof-size cap, and a local verify — before the wallet
//! puts the proof in a transaction. A prover that answers with anything else is refused, and the
//! job is cancelled.

use crate::RpcError;
use anyhow::{anyhow, Context, Result};
use randprotocol_core::confidential::ConfidentialExecutor;
use randprotocol_core::notes::{word8_to_hex, ShieldedAddress, Word8};
use randprotocol_core::types::TX_BINDING_WORDS;
use randprotocol_prover::key::fingerprint_of;
use randprotocol_prover::pairing::PairingLink;
use randprotocol_prover::wire::{fresh_reply_key, open_reply, seal_job, ProveJob, WitnessKind, WIRE_VERSION};
use randprotocol_zkvm::executor::ZkExecutor;
use randprotocol_zkvm::machine::FriProfile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The refusal for `--prover` on a chain whose bundle guest is v1 or v2 (VK-4, audit v6, decision
/// D33). Those guests take the spend key as a private input, so the only witness a prover could
/// be sent there carries it — and that witness path is retired: which guest a chain runs is
/// `rand_status.hc_bundle` as the node reports it, and whether a prover might receive a spend-key
/// witness was an `own=1` its own pairing link supplied, so a hostile prover beside a lying node
/// was handed the key. No wallet of this build seals a spend-key witness for anyone. Delegated
/// proving is for split-authorisation chains (guest v3, chains 17 and later); on an older chain
/// the wallet proves on this machine, as before.
pub const PRE_V3_REFUSAL: &str = "delegated proving needs a split-authorisation chain (bundle guest v3): this chain's bundle guest is v1 or v2, \
     whose witness carries the spend key, and the spend key never leaves the wallet — prove on this machine instead (drop --prover)";

/// Printed once per prover before a witness goes to it, and in `rand send`'s confirmation: the v3
/// witness carries `nk`, which opens every note this wallet ever received or spent, and moves
/// none of them (the auth proof, made on this machine over the spend key, is what spends). Said
/// of every pairing, `own=1` or not (VK-4): `own` is the link's word, and a link is the prover's
/// to write.
pub const VIEWING_KEY_WARNING: &str = "this prover can read this wallet's whole history; it cannot spend";

/// What `rand prover pair` shows before its y/N (VK-4): what the prover being paired will be
/// sent, the same for every pairing.
pub const PAIRING_DISCLOSURE: &str = "this prover will receive this wallet's viewing key: it can read the wallet's whole history; it cannot spend";

/// The validators' prover pool (`deploy/prover/README.md`, `docs/prover.md` §9): what `rand prover
/// pair --trusted` pairs with. One line per member, `<name> <fingerprint> <link>`: each member has
/// its OWN key, made on its host and never copied (audit v7, VK-9), so one host opens only the jobs
/// sealed to it, and re-keying one member changes only its line. The tokens are public and
/// authorise nothing by themselves; no link has `own=1`, so no wallet sends the pool a spend key.
pub const TRUSTED_PROVERS: &str = include_str!("trusted-provers.txt");

/// One member of [`TRUSTED_PROVERS`].
pub struct TrustedProver {
    pub name: String,
    pub fingerprint: String,
    pub link: PairingLink,
}

/// [`TRUSTED_PROVERS`], parsed; refuses a line whose link names another key than its pinned
/// fingerprint, or is not at `https://prover.randprotocol.org/m/<name>`.
pub fn trusted_provers() -> Result<Vec<TrustedProver>> {
    let mut out = Vec::new();
    for line in TRUSTED_PROVERS.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut it = line.splitn(3, ' ');
        let (Some(name), Some(fingerprint), Some(link)) = (it.next(), it.next(), it.next()) else {
            return Err(anyhow!("the built-in prover list: a malformed line"));
        };
        let link = PairingLink::parse(link).map_err(|e| anyhow!("the built-in prover {name}: {e}"))?;
        if link.fingerprint().to_string() != fingerprint {
            return Err(anyhow!("the built-in prover {name}: its link names another key than {fingerprint}"));
        }
        if link.url != format!("https://prover.randprotocol.org/m/{name}") {
            return Err(anyhow!("the built-in prover {name}: its link points at {}", link.url));
        }
        out.push(TrustedProver { name: name.to_string(), fingerprint: fingerprint.to_string(), link });
    }
    if out.is_empty() {
        return Err(anyhow!("the built-in prover list is empty"));
    }
    Ok(out)
}

/// RandProtocol prover keys that were retired (VK-9, monorepo#18): `<fingerprint> <date> <what>`
/// per line. A wallet released before a key was retired still pins it and cannot be told
/// otherwise; this list is what every release *after* the retirement carries, so an updated
/// wallet refuses the key wherever it comes from — a pairing file written by an older `rand
/// prover pair --trusted`, or a link someone hands it.
pub const RETIRED_PROVERS: &str = include_str!("retired-provers.txt");

/// One line of [`RETIRED_PROVERS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredProver {
    pub fingerprint: String,
    pub retired_on: String,
    pub what: String,
}

/// The entry of `list` (the format of [`RETIRED_PROVERS`]) for `fingerprint`, if it is retired.
pub fn retired_in(list: &str, fingerprint: &str) -> Option<RetiredProver> {
    list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).find_map(|line| {
        let mut it = line.splitn(3, ' ');
        let (fp, on, what) = (it.next()?, it.next()?, it.next().unwrap_or(""));
        (fp == fingerprint).then(|| RetiredProver { fingerprint: fp.to_string(), retired_on: on.to_string(), what: what.to_string() })
    })
}

/// [`retired_in`] this build's [`RETIRED_PROVERS`].
pub fn retired_prover(fingerprint: &str) -> Option<RetiredProver> {
    retired_in(RETIRED_PROVERS, fingerprint)
}

/// The refusal for a retired key: what it was, since when, and what to do.
pub fn retired_refusal(r: &RetiredProver) -> String {
    format!(
        "the prover key {} was retired on {} ({}): this wallet sends it nothing and keeps no pairing with it.          Run `rand prover pair --trusted` for the current RandProtocol provers, or pair your own prover",
        r.fingerprint, r.retired_on, r.what
    )
}

/// `--max-prover-fee`'s default: 1 RAND. A prover quoting more is refused before any bundle is
/// built, whatever the command (review I-1: the quote is the prover's to set, at any time).
pub const DEFAULT_MAX_PROVER_FEE: u64 = randprotocol_core::UNITS_PER_RAND;

/// The one rule for a quoted fee against the wallet's cap: at most `cap`, and `cap` 0 refuses any.
pub fn check_fee_cap(quoted: u64, cap: u64) -> Result<()> {
    if quoted > cap {
        return Err(anyhow!(
            "the prover quotes {} RAND; the cap is {} RAND (--max-prover-fee) — not building the bundle",
            randprotocol_core::format_amount(quoted),
            randprotocol_core::format_amount(cap)
        ));
    }
    Ok(())
}

/// Prover-supplied text as the wallet prints it: through the memo sanitiser (no control, format
/// or bidi characters, no terminal escapes), cut to 200 characters. A paired prover is not
/// trusted to write to this terminal (review M-6).
pub fn shown(text: &str) -> String {
    crate::memo_display::truncate(text, 200)
}

/// A sealed reply carries a ~1.2 MB proof as hex; 64 MiB is the wallet's own RPC reply cap.
const MAX_REPLY_BYTES: usize = 64 * 1024 * 1024;

/// The pairing this wallet keeps with one prover, at `<key>.prover.json` (mode 0600: the token is
/// a bearer credential). `Debug` and [`show`](Self::show) never print the token.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairedProver {
    pub url: String,
    /// The prover's ML-KEM-768 encapsulation key, hex.
    pub kem_ek: String,
    /// The pairing token, hex.
    pub token: String,
    /// The link said `own=1` (`rand-prover pair --own`: a machine the wallet's owner runs). A
    /// label, shown by `rand prover show` — it gates nothing (VK-4): every pairing is sent the
    /// same viewing-key witness and told the same thing, and no pairing is sent a spend key.
    pub own: bool,
    /// `fingerprint_of(kem_ek)`, `XXXX-XXXX-XXXX-XXXX`.
    pub fingerprint: String,
    pub name: Option<String>,
}

impl std::fmt::Debug for PairedProver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairedProver")
            .field("url", &self.shown_url())
            .field("fingerprint", &self.fingerprint)
            .field("own", &self.own)
            .field("name", &self.name.as_deref().map(shown))
            .finish_non_exhaustive()
    }
}

impl PairedProver {
    pub fn path_for(key_file: &Path) -> PathBuf {
        let mut s = key_file.as_os_str().to_os_string();
        s.push(".prover.json");
        PathBuf::from(s)
    }

    pub fn from_link(link: &PairingLink, name: Option<String>) -> PairedProver {
        PairedProver {
            url: link.url.clone(),
            kem_ek: hex::encode(&link.kem_ek),
            token: hex::encode(link.token),
            own: link.own,
            fingerprint: link.fingerprint().to_string(),
            name,
        }
    }

    pub fn load(key_file: &Path) -> Result<Option<PairedProver>> {
        let path = PairedProver::path_for(key_file);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!(e).context(format!("reading {}", path.display()))),
        };
        let p: PairedProver = serde_json::from_str(&text).with_context(|| format!("decoding {}", path.display()))?;
        // The file names its own fingerprint; a key edited under it is caught here, not at the prover.
        let ek = p.kem_ek_bytes()?;
        if fingerprint_of(&ek).to_string() != p.fingerprint {
            return Err(anyhow!("{}: the prover key does not match the fingerprint recorded beside it", path.display()));
        }
        p.token_bytes()?;
        Ok(Some(p))
    }

    /// Writes `<key>.prover.json`, mode 0600, replacing any earlier pairing (a re-pair).
    pub fn save(&self, key_file: &Path) -> Result<()> {
        self.check_not_retired()?;
        let p = PairedProver::path_for(key_file);
        let tmp = p.with_extension("json.tmp");
        // As `Contacts::save`: a stale temp file keeps its own mode through `open(create)`, so it
        // is removed and created afresh, then pinned 0600 anyway.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(tmp, p)?;
        Ok(())
    }

    /// Deletes the pairing; `false` when there was none.
    pub fn forget(key_file: &Path) -> Result<bool> {
        match std::fs::remove_file(PairedProver::path_for(key_file)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The URL as the wallet prints it (VK-5, audit v6): through [`shown`], like every other
    /// prover-supplied string — the link it came in was the prover's to write, and a raw URL
    /// could carry a terminal escape that redraws the line it is printed on. `PairingLink::parse`
    /// refuses such a URL before it gets here; this holds for a `<key>.prover.json` that did not
    /// come through it. Only ever for display: requests go to [`url`](Self::url) itself.
    pub fn shown_url(&self) -> String {
        shown(&self.url)
    }

    /// Refuses a pairing whose key is on [`RETIRED_PROVERS`] (VK-9). Checked before a pairing is
    /// stored and before anything is sent to the prover, so a pairing file an older release wrote
    /// stops working at the update instead of going on trusting a key the pool no longer holds.
    pub fn check_not_retired(&self) -> Result<()> {
        match retired_prover(&self.fingerprint) {
            Some(r) => Err(anyhow!(retired_refusal(&r))),
            None => Ok(()),
        }
    }

    /// What `rand prover show` prints: everything but the token, the name and URL sanitised.
    pub fn show(&self) -> String {
        let mut out = format!(
            "name: {}\nurl: {}\nfingerprint: {}\nown: {}\nkem_ek: {}",
            self.name.as_deref().map_or_else(|| "-".to_string(), shown),
            self.shown_url(),
            self.fingerprint,
            if self.own { "yes" } else { "no" },
            self.kem_ek
        );
        if let Some(r) = retired_prover(&self.fingerprint) {
            out.push_str(&format!("\nRETIRED: {}", retired_refusal(&r)));
        }
        out
    }

    /// What `rand prover pair` shows before it asks (VK-4, audit v6): who is being paired — the
    /// fingerprint of the key the link carries, which `prover_info` must then answer with, and
    /// the URL — and [`PAIRING_DISCLOSURE`], what that prover will receive. The same two lines
    /// whatever the link's `own` says.
    pub fn pairing_confirmation(&self) -> Vec<String> {
        vec![format!("prover {} at {}", shown(&self.fingerprint), self.shown_url()), PAIRING_DISCLOSURE.to_string()]
    }

    /// What `rand prover pair` prints once the pairing is saved.
    pub fn paired_line(&self) -> String {
        format!("paired {} at {} (own: {})", shown(&self.fingerprint), self.shown_url(), if self.own { "yes" } else { "no" })
    }

    /// The name to print for this prover: its `--name`, else its URL — sanitised either way.
    pub fn label(&self) -> String {
        self.name.as_deref().map_or_else(|| self.shown_url(), shown)
    }

    fn kem_ek_bytes(&self) -> Result<Vec<u8>> {
        hex::decode(&self.kem_ek).map_err(|e| anyhow!("the paired prover's key is not hex: {e}"))
    }

    fn token_bytes(&self) -> Result<Zeroizing<[u8; 32]>> {
        let mut t = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.token, &mut t[..]).map_err(|e| anyhow!("the pairing token is not 64 hex digits: {e}"))?;
        Ok(t)
    }
}

/// The clients' rule for a prover URL: `https://` anywhere, plain `http://` only to this machine
/// (`localhost`, `127.0.0.1`, `[::1]`). A job is sealed either way, but the pairing token travels
/// in it and the reply's timing and size are visible to anyone on the path.
pub fn check_prover_url(url: &str) -> Result<()> {
    // The link parser's own rule first (printable ASCII only, VK-5), for a URL that reached here
    // another way — a `<key>.prover.json` edited by hand — and every refusal below names the URL
    // as it may be shown, never raw.
    randprotocol_prover::pairing::check_link_url(url).map_err(|e| anyhow!("the prover URL: {e}"))?;
    let named = shown(url);
    let u = reqwest::Url::parse(url).map_err(|e| anyhow!("{named}: not a URL ({e}); a prover URL is https:// (or http:// to 127.0.0.1/localhost)"))?;
    // `http://localhost:80@evil.com/` names host evil.com: credentials in a prover URL are refused
    // outright, and the host checked is the one the URL resolves to, never a prefix of its text.
    if !u.username().is_empty() || u.password().is_some() {
        return Err(anyhow!("{named}: a prover URL carries no user name or password"));
    }
    let host = u.host_str().unwrap_or("");
    match u.scheme() {
        "https" if !host.is_empty() => Ok(()),
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]") => Ok(()),
        "http" => Err(anyhow!("{named}: a prover is reached over https anywhere but 127.0.0.1/localhost")),
        _ => Err(anyhow!("{named}: a prover URL is https:// (or http:// to 127.0.0.1/localhost)")),
    }
}

/// The name a FRI profile goes by on the wire (`ZkExecutor::profile_from_str`'s inverse).
fn profile_name(p: FriProfile) -> &'static str {
    match p {
        FriProfile::Test => "test",
        FriProfile::Production => "production",
    }
}

/// How one pinned pool member answered `rand prover pair --trusted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberOutcome {
    /// Answered with its pinned key, but its queue is full.
    Busy,
    /// Did not answer (down, or the URL is gone).
    Unreachable,
    /// Answered with a key other than the pinned one.
    WrongKey,
}

/// The first release whose pinned pool matches the live one (members `a` and `b`).
pub const POOL_RELEASE: &str = "0.8.2";

/// What `pair --trusted` says when no member could be paired (CLI-301). A busy member answered
/// with its pinned key, so the pool is fine: try again. A member answering with another key is
/// proof this build's pins are stale: update. Only unreachable members prove nothing about the
/// build, so that is "try later", with a pointer to a newer rand if it persists.
pub fn trusted_pool_failure(outcomes: &[MemberOutcome]) -> String {
    if outcomes.contains(&MemberOutcome::Busy) {
        return "every RandProtocol prover that answered is busy; try again in a minute, or pair your own".into();
    }
    if outcomes.contains(&MemberOutcome::WrongKey) {
        return format!(
            "a RandProtocol prover answers with a key other than the one this rand build pins — this build is out of date, not the provers down. \
             Update rand to version {POOL_RELEASE} or later and run `rand prover pair --trusted` again, or pair your own prover"
        );
    }
    format!(
        "the RandProtocol provers cannot be reached right now; try again later, or pair your own prover. \
         If this keeps happening, check for a newer rand (version {POOL_RELEASE} or later pins the current provers)"
    )
}

/// Classify a failed `prover_info` for [`trusted_pool_failure`].
pub fn classify_info_error(e: &anyhow::Error) -> MemberOutcome {
    if format!("{e:#}").contains("answers with key fingerprint") { MemberOutcome::WrongKey } else { MemberOutcome::Unreachable }
}

/// A paired prover, reached over HTTP.
pub struct RemoteProver {
    paired: PairedProver,
    http: reqwest::Client,
    /// How often `prover_status` is asked (1 s).
    pub(crate) poll: Duration,
    /// How long a job may take, queue included (20 minutes), before it is cancelled.
    pub(crate) max_wait: Duration,
    /// Verify the returned proof on this machine before using it (on unless `RAND_PROVER_NO_VERIFY=1`).
    pub(crate) verify_locally: bool,
    info: tokio::sync::OnceCell<Value>,
    /// The digest a proof's own public values publish (`bundle_proof_digest`, structural and
    /// cheap). A seam so the unit tests' fake proofs need not decode; the real executor otherwise.
    pub(crate) published_digest: PublishedDigest,
    /// Set once [`VIEWING_KEY_WARNING`] has been printed, so it is said once per prover, not once
    /// per job.
    warned_history: std::sync::atomic::AtomicBool,
    /// The largest fee this wallet pays a prover, in RAND base units (`--max-prover-fee`).
    max_fee: u64,
    /// Set once the "prover fee" line has been shown, so `rand send` says it once (review M-1).
    fee_announced: std::sync::atomic::AtomicBool,
}

/// The prover link's HTTP client: 10 s to connect, 60 s a request, through `proxy` or the
/// process's default proxy.
fn prover_http(proxy: Option<reqwest::Proxy>) -> Result<reqwest::Client> {
    crate::http_builder(proxy)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()
        .context("building the prover's http client")
}

/// Reads the digest a bundle proof of the guest `hc` publishes, at a FRI profile.
pub(crate) type PublishedDigest = std::sync::Arc<dyn Fn(FriProfile, &Word8, &[u8]) -> Result<Word8> + Send + Sync>;

/// Keyed by the chain's `hc_bundle` — the heights a proof must declare are that guest's
/// ([`ZkExecutor::bundle_heights_for`]), exactly as the ledger reads them.
fn executor_digest(profile: FriProfile, hc: &Word8, proof: &[u8]) -> Result<Word8> {
    ZkExecutor::new(profile).hidden_bundle_proof_digest_for(hc, proof).map_err(|e| anyhow!("{e}"))
}

impl RemoteProver {
    pub fn new(paired: PairedProver) -> RemoteProver {
        let http = prover_http(None).expect("an http client");
        let no_verify = std::env::var("RAND_PROVER_NO_VERIFY").is_ok_and(|v| v == "1");
        RemoteProver {
            paired,
            http,
            poll: Duration::from_secs(1),
            max_wait: Duration::from_secs(20 * 60),
            verify_locally: !no_verify,
            info: tokio::sync::OnceCell::new(),
            published_digest: std::sync::Arc::new(executor_digest),
            warned_history: std::sync::atomic::AtomicBool::new(false),
            max_fee: DEFAULT_MAX_PROVER_FEE,
            fee_announced: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// This prover, reached through the proxy at `url` (`--proxy`, issue #148) — or, for `None`,
    /// the process's default ([`crate::set_default_proxy`]), which [`RemoteProver::new`] already
    /// uses.
    pub fn with_proxy(mut self, url: Option<&str>) -> Result<RemoteProver> {
        self.http = prover_http(url.map(crate::parse_proxy).transpose()?)?;
        Ok(self)
    }

    /// The cap on a quoted fee (`--max-prover-fee`, base units); 0 refuses any fee.
    pub fn with_max_fee(mut self, cap: u64) -> RemoteProver {
        self.max_fee = cap;
        self
    }

    /// `true` the first time only: whether the "prover fee" line is still to be shown.
    pub fn announce_fee(&self) -> bool {
        !self.fee_announced.swap(true, std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether [`VIEWING_KEY_WARNING`] has been shown for this prover.
    pub fn warned_history(&self) -> bool {
        self.warned_history.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The history warning, once: `Some(line)` the first time a viewing-key witness is headed
    /// for this prover, `None` afterwards. For every pairing: an `own=1` one used to be skipped,
    /// but `own` is only what the prover's link said (VK-4).
    /// `rand send` shows it in the confirmation before its y/N, so the user can decline; a command
    /// that asks nothing gets it from [`prove`](Self::prove), before the job is sent.
    pub fn history_warning(&self) -> Option<String> {
        if self.warned_history.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        Some(format!("warning: {} — {VIEWING_KEY_WARNING}", self.paired.label()))
    }

    /// The fee this prover quotes in `prover_info` (spec §5): its shielded address and the amount
    /// in RAND base units, or `None` when it charges nothing. A quote that does not parse is an
    /// error, never read as "free": the prover would refuse every job that did not pay it. A quote
    /// above this wallet's cap ([`with_max_fee`](Self::with_max_fee)) is refused here — the one
    /// place every `--prover` command learns the fee, before any bundle is built.
    pub async fn fee(&self) -> Result<Option<(ShieldedAddress, u64)>> {
        let info = self.info().await?;
        let fee = parse_fee(&info["fee"]).map_err(|e| anyhow!("the prover {} quotes a fee this wallet cannot read: {e}", self.paired.label()))?;
        if let Some((_, amount)) = &fee {
            check_fee_cap(*amount, self.max_fee)?;
        }
        Ok(fee)
    }

    pub fn paired(&self) -> &PairedProver {
        &self.paired
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))?;
        let resp = self
            .http
            .post(&self.paired.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| anyhow!(e).context(format!("{method}: reaching the prover at {}", self.paired.shown_url())))?;
        let bytes = crate::read_capped(resp, MAX_REPLY_BYTES).await?;
        let resp: Value = serde_json::from_slice(&bytes).with_context(|| format!("{method}: the prover's reply is not JSON"))?;
        if let Some(err) = resp.get("error") {
            let message = shown(err.get("message").and_then(Value::as_str).unwrap_or("unknown"));
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let data = err.get("data").filter(|d| !d.is_null()).cloned();
            return Err(RpcError { code, message, data }.into());
        }
        resp.get("result").cloned().with_context(|| format!("{method}: the prover's reply has no result"))
    }

    /// `prover_info`, once per `RemoteProver`; refused when its key's fingerprint is not the one
    /// this wallet paired with.
    pub async fn info(&self) -> Result<Value> {
        let info = self
            .info
            .get_or_try_init(|| async {
                // Before any request: a retired key is not asked anything (VK-9).
                self.paired.check_not_retired()?;
                let info = self.call("prover_info", json!([])).await?;
                let got = info["kem_fingerprint"].as_str().unwrap_or("");
                if got != self.paired.fingerprint {
                    return Err(anyhow!(
                        "the prover at {} answers with key fingerprint {:?}, but this wallet paired with {} — not sending it anything",
                        self.paired.shown_url(),
                        shown(got),
                        self.paired.fingerprint
                    ));
                }
                Ok(info)
            })
            .await?;
        Ok(info.clone())
    }

    /// Seal, submit, poll, open, check. `expected` and `proof_cap` are the wallet's own numbers:
    /// the digest it computed from its own plaintext and the chain's `max_proof_bytes`.
    ///
    /// `inputs` is a **viewing-key** witness — bundle guest v3's, `nk` and a salt — and the job
    /// says so; there is no other kind to send (VK-4, audit v6). A guest other than v3 is refused
    /// here, before the prover is asked anything: its witness would carry the spend key.
    pub async fn prove(
        &self,
        hc: &Word8,
        profile: FriProfile,
        inputs: &[u32],
        binding: &[u32; TX_BINDING_WORDS],
        expected: &Word8,
        proof_cap: usize,
    ) -> Result<(Vec<u8>, u8)> {
        if *hc != ZkExecutor::hc_hidden_bundle_v3() {
            return Err(anyhow!(PRE_V3_REFUSAL));
        }
        self.paired.check_not_retired()?;
        let witness_kind = WitnessKind::ViewingKey;
        // What this prover can then see, once, before anything is sent — whatever its pairing's
        // `own` says.
        if let Some(line) = self.history_warning() {
            eprintln!("{line}");
        }
        let info = self.info().await?;
        let has = |field: &str, want: &str| info[field].as_array().is_some_and(|a| a.iter().any(|v| v.as_str() == Some(want)));
        let hc_hex = word8_to_hex(hc);
        if !has("hc_bundles", &hc_hex) {
            return Err(anyhow!("the prover {} does not prove this chain's bundle guest ({hc_hex})", self.paired.label()));
        }
        let pname = profile_name(profile);
        if !has("profiles", pname) {
            return Err(anyhow!("the prover {} does not prove under this chain's FRI profile ({pname})", self.paired.label()));
        }
        if !has("witness_kinds", witness_kind.as_str()) {
            return Err(anyhow!("the prover {} does not accept {} witnesses", self.paired.label(), witness_kind.as_str()));
        }
        let ek = self.paired.kem_ek_bytes()?;
        let reply_key = Zeroizing::new(fresh_reply_key());
        let sealed = {
            let job = ProveJob {
                version: WIRE_VERSION,
                token: *self.paired.token_bytes()?,
                witness_kind,
                hc_bundle: *hc,
                profile: pname.to_string(),
                binding: *binding,
                inputs: inputs.to_vec(),
                reply_key: *reply_key,
            };
            seal_job(&ek, &job).map_err(|e| anyhow!("sealing the job: {e}"))?
            // `job` (the witness, the token, the reply key) is zeroized here.
        };
        let job = match self.call("prover_submit", json!([hex::encode(&sealed)])).await {
            Ok(v) => v["job"].as_str().context("prover_submit returned no job id")?.to_string(),
            Err(e) => return Err(submit_error(e, &self.paired.label())),
        };
        match self.finish(&job, &reply_key, hc, profile, binding, expected, proof_cap).await {
            Ok(out) => Ok(out),
            Err(e) => {
                // Best effort: a job that will not be used should not hold the prover's queue.
                let _ = self.call("prover_cancel", json!([job])).await;
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish(
        &self,
        job: &str,
        reply_key: &[u8; 32],
        hc: &Word8,
        profile: FriProfile,
        binding: &[u32; TX_BINDING_WORDS],
        expected: &Word8,
        proof_cap: usize,
    ) -> Result<(Vec<u8>, u8)> {
        let started = Instant::now();
        let mut shown = String::new();
        // Set while `prover_status` cannot be reached, so an outage is announced once, not per poll.
        let mut unreachable = false;
        let sealed_reply = loop {
            if started.elapsed() > self.max_wait {
                return Err(anyhow!("the prover did not finish within {:.0?}; the job was cancelled", self.max_wait));
            }
            // A transport failure (a reset, the client's timeout, a proxy's 502 page) says nothing
            // about the job, which may be seconds from done: keep polling until `max_wait`. Only
            // the prover's own JSON-RPC error (an unknown job after a restart, say) ends the wait.
            let s = match self.call("prover_status", json!([job])).await {
                Ok(s) => {
                    unreachable = false;
                    s
                }
                Err(e) if is_transport_error(&e) => {
                    if !unreachable {
                        eprintln!("prover {} unreachable ({e:#}), retrying…", self.paired.label());
                        unreachable = true;
                        // The next state line is printed again once it answers.
                        shown.clear();
                    }
                    tokio::time::sleep(self.poll).await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let line = match s["state"].as_str().unwrap_or("") {
                "queued" => match s["position"].as_u64() {
                    Some(p) => format!("queued on {} at position {p}…", self.paired.label()),
                    None => format!("queued on {}…", self.paired.label()),
                },
                "proving" => format!("proving on {}…", self.paired.label()),
                "done" => {
                    let hex_reply = s["reply"].as_str().context("the prover said done but sent no reply")?;
                    break hex::decode(hex_reply).map_err(|_| anyhow!("the prover's reply is not hex"))?;
                }
                "failed" => {
                    return Err(anyhow!("the prover failed the job: {}", self::shown(s["error"].as_str().unwrap_or("no reason given"))));
                }
                "expired" => {
                    return Err(anyhow!("the prover did not finish within its own reply window (the job expired)"));
                }
                other => return Err(anyhow!("the prover reported job state {other:?}")),
            };
            if line != shown {
                eprintln!("{line}");
                shown = line;
            }
            tokio::time::sleep(self.poll).await;
        };
        let reply = open_reply(reply_key, &sealed_reply).map_err(|e| anyhow!("opening the prover's reply: {e}"))?;
        // `wallet::check_proof_size`'s rule, in a bundle's words (its message names a call proof).
        if reply.proof.len() > proof_cap {
            return Err(anyhow!(
                "the prover's bundle proof is {} bytes, over this chain's {proof_cap}-byte cap (max_proof_bytes); not using it",
                reply.proof.len()
            ));
        }
        // The digest is read off the proof itself — `verify_bundle` never looks at it, and the
        // reply's `digest` field is only the prover's word — and checked whatever `verify_locally`.
        let label = self.paired.label();
        let published = (self.published_digest)(profile, hc, &reply.proof)
            .map_err(|e| anyhow!("the prover {label}'s proof does not decode as a bundle proof: {e}; not using it"))?;
        if published != *expected {
            return Err(anyhow!(
                "the prover {label}'s proof publishes digest {} but this wallet built {} — not using it",
                word8_to_hex(&published),
                word8_to_hex(expected)
            ));
        }
        if reply.digest != published {
            return Err(anyhow!(
                "the prover {label} claimed digest {} but its proof publishes {} — not using it",
                word8_to_hex(&reply.digest),
                word8_to_hex(&published)
            ));
        }
        if self.verify_locally {
            eprintln!("verifying the prover's proof on this machine…");
            ZkExecutor::new(profile)
                .verify_bundle(hc, &reply.proof, binding)
                .map_err(|e| anyhow!("the prover's proof did not verify on this machine: {e}"))?;
        }
        Ok((reply.proof, reply.tier))
    }
}

/// `prover_info.fee`: `null` (or absent) is no fee; otherwise `{amount, address}`, the amount in base
/// units as a decimal string (the RPC convention), the address a `rand1…` shielded address. A
/// zero amount is no fee.
fn parse_fee(v: &Value) -> Result<Option<(ShieldedAddress, u64)>> {
    if v.is_null() {
        return Ok(None);
    }
    let amount = v["amount"].as_str().ok_or_else(|| anyhow!("no amount string"))?;
    if amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) {
        return Err(anyhow!("the amount is not a decimal string of base units"));
    }
    let amount: u64 = amount.parse().map_err(|_| anyhow!("the amount does not fit 64 bits"))?;
    let address = v["address"].as_str().ok_or_else(|| anyhow!("no address"))?;
    let address = ShieldedAddress::parse_any(address).map_err(|e| anyhow!("the address: {e}"))?;
    Ok((amount > 0).then_some((address, amount)))
}

/// Whether a failed [`RemoteProver::call`] never got a JSON-RPC answer from the prover — the
/// request did not go through, or what came back was not the prover's (not JSON, no result, over
/// the cap) — as opposed to the prover's own [`RpcError`].
fn is_transport_error(e: &anyhow::Error) -> bool {
    e.downcast_ref::<RpcError>().is_none()
}

/// A `prover_submit` refusal in words: `busy` names the queue, the others what the prover said.
fn submit_error(e: anyhow::Error, label: &str) -> anyhow::Error {
    let Some(r) = e.downcast_ref::<RpcError>() else { return e };
    let data = r.data.clone().unwrap_or(Value::Null);
    match r.code {
        -32005 => anyhow!(
            "the prover {label} is busy: its queue holds {} of {} jobs; try again later",
            data["depth"].as_u64().map_or("?".into(), |d| d.to_string()),
            data["max"].as_u64().map_or("?".into(), |d| d.to_string())
        ),
        -32003 => anyhow!("the prover {label} does not know this wallet's pairing token: pair again (rand prover pair <link>)"),
        -32004 => anyhow!("the prover {label} refused the witness kind: {}", shown(data["reason"].as_str().unwrap_or(&r.message))),
        -32000 => anyhow!("the prover {label} refused the job: {}", shown(data["reason"].as_str().unwrap_or(&r.message))),
        -32006 => anyhow!("the prover {label} refused the job's fee: {}", shown(data["reason"].as_str().unwrap_or(&r.message))),
        _ => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rpc::{rpc_fn, Reply};
    use randprotocol_core::notes::word8_to_hex;
    use randprotocol_prover::key::ProverKey;
    use randprotocol_prover::wire::{open_job, seal_reply, ProveReply};
    use randprotocol_zkvm::executor::ZkExecutor;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    /// The built-in list is the pool's members, each with its own key at its own URL; none is an
    /// `own=1` link; and the retired shared key (RGTF-7HKJ-XZFV-GQ1J, audit v7 VK-9) is gone.
    #[test]
    fn the_trusted_provers_are_the_pools_members_each_with_its_own_key() {
        let members = trusted_provers().expect("the built-in list parses");
        assert_eq!(members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let mut keys = std::collections::HashSet::new();
        for m in &members {
            assert!(!m.link.own, "{}: the pool is nobody's own prover", m.name);
            check_prover_url(&m.link.url).expect("an https URL");
            assert!(keys.insert(m.fingerprint.clone()), "{}: two members share a key", m.name);
        }
        assert!(!TRUSTED_PROVERS.contains("RGTF-7HKJ-XZFV-GQ1J"), "the retired shared key is still pinned");
        // The live pool (CLI-303): these are the fingerprints and URLs the wallets pin too
        // (clients' `trusted-prover-pool.json`); a change to either is a pool change and edits this line.
        let live: Vec<(&str, &str, &str)> = members.iter().map(|m| (m.name.as_str(), m.fingerprint.as_str(), m.link.url.as_str())).collect();
        assert_eq!(
            live,
            [
                ("a", "4SK4-P64N-XWEN-ZSZZ", "https://prover.randprotocol.org/m/a"),
                ("b", "0XZX-NZ1J-SPMB-GWZN", "https://prover.randprotocol.org/m/b"),
            ]
        );
    }

    const EXPECTED: Word8 = [7; 8];
    const BINDING: [u32; TX_BINDING_WORDS] = [3; TX_BINDING_WORDS];

    /// What the fake answers `prover_status` with once a job is in.
    #[derive(Clone, Copy)]
    enum Finish {
        /// `done`: the reply claims digest `EXPECTED` xor `flip`; its proof is `proof_len` bytes whose
        /// first 32 carry the digest it "publishes" (`EXPECTED` xor `publish_flip`, read by [`stub_digest`]).
        Done { flip: u32, publish_flip: u32, proof_len: usize },
        /// `proving`, for ever.
        Never,
        /// `failed`, with this error.
        Failed(&'static str),
        /// `expired`.
        Expired,
    }

    struct Fake {
        key: ProverKey,
        info: Value,
        finish: Finish,
        /// Every method asked, in order.
        seen: Vec<String>,
        reply_key: Option<[u8; 32]>,
        /// Answers to the first `prover_status` calls, one each, before `finish` takes over.
        status_first: std::collections::VecDeque<Reply>,
        /// The witness kind of the last job submitted.
        kind: Option<WitnessKind>,
    }

    fn info_for(key: &ProverKey) -> Value {
        json!({
            "version": "0.6.2",
            "kem_fingerprint": key.fingerprint().to_string(),
            "kem_ek": hex::encode(key.kem_ek()),
            "hc_bundles": [word8_to_hex(&ZkExecutor::hc_hidden_bundle_v3())],
            "profiles": ["test", "production"],
            "backend": "cpu",
            "witness_kinds": ["viewing_key"],
            "queue": { "depth": 0, "max": 8, "proving": 0 },
            "fee": null,
        })
    }

    /// A prover behind a real socket, answering from `Fake`; returns the pairing and the state.
    async fn fake(finish: Finish, own: bool, edit_info: impl FnOnce(&mut Value)) -> (PairedProver, Arc<Mutex<Fake>>) {
        let key = ProverKey::generate();
        let mut info = info_for(&key);
        edit_info(&mut info);
        let kem_ek = key.kem_ek().to_vec();
        let state = Arc::new(Mutex::new(Fake { key, info, finish, seen: Vec::new(), reply_key: None, status_first: Default::default(), kind: None }));
        let s = state.clone();
        let url = rpc_fn(move |method, params| {
            let mut f = s.lock().unwrap();
            f.seen.push(method.to_string());
            match method {
                "prover_info" => Reply::Ok(f.info.clone()),
                "prover_submit" => {
                    let sealed = hex::decode(params[0].as_str().unwrap()).unwrap();
                    let job = open_job(f.key.dk(), &sealed).expect("the wallet sealed the job to this prover");
                    assert_eq!(job.binding, BINDING);
                    assert_eq!(job.profile, "test");
                    assert_eq!(job.inputs, vec![1, 2, 3]);
                    f.kind = Some(job.witness_kind);
                    assert_eq!(job.hc_bundle, ZkExecutor::hc_hidden_bundle_v3());
                    assert_eq!(job.token, [9; 32]);
                    assert_eq!(job.version, WIRE_VERSION);
                    f.reply_key = Some(job.reply_key);
                    Reply::Ok(json!({ "job": "j1" }))
                }
                "prover_status" if !f.status_first.is_empty() => f.status_first.pop_front().unwrap(),
                "prover_status" => match f.finish {
                    Finish::Never => Reply::Ok(json!({ "state": "proving" })),
                    Finish::Failed(error) => Reply::Ok(json!({ "state": "failed", "error": error })),
                    Finish::Expired => Reply::Ok(json!({ "state": "expired" })),
                    Finish::Done { flip, publish_flip, proof_len } => {
                        let mut digest = EXPECTED;
                        digest[0] ^= flip;
                        let mut published = EXPECTED;
                        published[0] ^= publish_flip;
                        let mut proof = vec![0; proof_len];
                        for (i, w) in published.iter().enumerate() {
                            proof[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
                        }
                        let reply = ProveReply { proof, digest, tier: 14 };
                        let sealed = seal_reply(&f.reply_key.unwrap(), &reply);
                        Reply::Ok(json!({ "state": "done", "reply": hex::encode(sealed) }))
                    }
                },
                "prover_cancel" => Reply::Ok(json!({ "cancelled": true })),
                _ => Reply::Err(-32601, "method not found"),
            }
        })
        .await;
        let link = PairingLink { kem_ek, url, token: [9; 32], own };
        (PairedProver::from_link(&link, Some("box".into())), state)
    }

    fn quick(paired: PairedProver) -> RemoteProver {
        let mut r = RemoteProver::new(paired);
        r.poll = Duration::from_millis(20);
        // A guard that stops checking should fail its test, not hang it.
        r.max_wait = Duration::from_secs(5);
        r.verify_locally = false;
        r.published_digest = Arc::new(stub_digest);
        r
    }

    /// The fake's proofs publish their first 32 bytes as the digest.
    fn stub_digest(_: FriProfile, _: &Word8, proof: &[u8]) -> Result<Word8> {
        let mut d = [0u32; 8];
        for (i, w) in d.iter_mut().enumerate() {
            *w = u32::from_le_bytes(proof.get(4 * i..4 * i + 4).context("short")?.try_into().unwrap());
        }
        Ok(d)
    }

    async fn prove(r: &RemoteProver, cap: usize) -> Result<(Vec<u8>, u8)> {
        r.prove(&ZkExecutor::hc_hidden_bundle_v3(), FriProfile::Test, &[1, 2, 3], &BINDING, &EXPECTED, cap).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_honest_reply_is_accepted() {
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        let (proof, tier) = prove(&quick(paired), 1000).await.unwrap();
        assert_eq!((proof.len(), tier), (100, 14));
        assert_eq!(state.lock().unwrap().seen, ["prover_info", "prover_submit", "prover_status"], "one info, no cancel");
        assert_eq!(state.lock().unwrap().kind, Some(WitnessKind::ViewingKey), "the only kind a wallet sends");
    }

    async fn vk(r: &RemoteProver) -> Result<(Vec<u8>, u8)> {
        prove(r, 1000).await
    }

    /// Split authorisation: a viewing-key witness (bundle guest v3) goes to any paired prover —
    /// `own` or not — and every prover is warned about once, before the first job, never again
    /// for the same prover. An `own=1` pairing gets the warning too (VK-4): the flag is the
    /// link's word, and the link is the prover's to write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_viewing_key_witness_goes_to_any_paired_prover_with_one_warning() {
        for own in [false, true] {
            let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, own, |_| {}).await;
            let r = quick(paired);
            assert!(!r.warned_history());
            vk(&r).await.expect("a viewing-key job needs no own pairing");
            assert!(r.warned_history(), "own={own}: the prover is told what it can read");
            assert_eq!(r.history_warning(), None, "already said: `rand send`'s confirmation shows it only once too");
            assert_eq!(state.lock().unwrap().kind, Some(WitnessKind::ViewingKey));
            vk(&r).await.expect("and again");
        }
    }

    /// The warning moved before `rand send`'s y/N: taken there (`history_warning`), the proof that
    /// follows prints nothing more — one warning per send, shown where it can be declined.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_history_warning_taken_by_the_confirmation_is_not_repeated() {
        for own in [false, true] {
            let (paired, _) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, own, |_| {}).await;
            let r = quick(paired);
            let line = r.history_warning().expect("the first time, own or not");
            assert!(line.contains(VIEWING_KEY_WARNING) && line.contains("box"), "{line}");
            assert_eq!(r.history_warning(), None, "once");
            vk(&r).await.unwrap();
            assert!(r.warned_history());
        }
    }

    /// `prover_info.fee`: null is no fee; `{amount, address}` in base units and `rand1…`; anything
    /// malformed is an error, never "free".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_quoted_fee_is_read_from_prover_info() {
        let to = ShieldedAddress { pk: [4; 8], kem_ek: vec![5; randprotocol_core::notes::KEM_EK_BYTES] };
        let (paired, _) = fake(Finish::Never, false, |_| {}).await;
        assert_eq!(quick(paired).fee().await.unwrap(), None);
        let addr = to.to_string();
        let (paired, _) = fake(Finish::Never, false, |i| i["fee"] = json!({ "amount": "250000000", "address": addr })).await;
        assert_eq!(quick(paired).fee().await.unwrap(), Some((to.clone(), 250_000_000)));
        let addr = to.to_string();
        let (paired, _) = fake(Finish::Never, false, |i| i["fee"] = json!({ "amount": "0", "address": addr })).await;
        assert_eq!(quick(paired).fee().await.unwrap(), None, "a zero quote is no fee");
        for bad in [json!({ "amount": 5, "address": to.to_string() }), json!({ "amount": "-5", "address": to.to_string() }),
                    json!({ "amount": "1e9", "address": to.to_string() }), json!({ "amount": "99999999999999999999", "address": to.to_string() }),
                    json!({ "amount": "5", "address": "rand1nope" }), json!({ "amount": "5" }), json!("5")] {
            let b = bad.clone();
            let (paired, _) = fake(Finish::Never, false, move |i| i["fee"] = b).await;
            let e = quick(paired).fee().await.unwrap_err().to_string();
            assert!(e.contains("quotes a fee this wallet cannot read"), "{bad}: {e}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fee_refusal_says_so() {
        let key = ProverKey::generate();
        let info = info_for(&key);
        let url = rpc_fn(move |method, _| match method {
            "prover_info" => Reply::Ok(info.clone()),
            "prover_submit" => Reply::ErrData(-32006, "the prover fee is not paid".into(), json!({ "reason": "the fee paid is below the quoted 5 base units" })),
            _ => Reply::Err(-32601, "method not found"),
        })
        .await;
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url, token: [9; 32], own: true };
        let e = prove(&quick(PairedProver::from_link(&link, None)), 1000).await.unwrap_err().to_string();
        assert!(e.contains("refused the job's fee: the fee paid is below the quoted 5"), "{e}");
    }

    /// Review M-6: prover-supplied text is sanitised before the wallet prints it — a refusal
    /// reason carrying a terminal escape arrives neutralised, and the fee cap is applied at `fee()`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prover_text_is_sanitised_and_a_quote_over_the_cap_is_refused() {
        let key = ProverKey::generate();
        let info = info_for(&key);
        let url = rpc_fn(move |method, _| match method {
            "prover_info" => Reply::Ok(info.clone()),
            "prover_submit" => Reply::ErrData(-32006, "fee\u{1b}[2J".into(), json!({ "reason": "paid\u{1b}]0;owned\u{7}\n\u{202e}evil" })),
            _ => Reply::Err(-32601, "method not found"),
        })
        .await;
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url, token: [9; 32], own: true };
        let e = prove(&quick(PairedProver::from_link(&link, None)), 1000).await.unwrap_err().to_string();
        assert!(e.contains("refused the job's fee: paid"), "{e}");
        assert!(!e.chars().any(|c| c.is_control() || c == '\u{202e}'), "no escape, bell, newline or bidi override: {e:?}");
        assert_eq!(shown(&"x".repeat(500)).chars().count(), 200, "bounded");
        let to = ShieldedAddress { pk: [4; 8], kem_ek: vec![5; randprotocol_core::notes::KEM_EK_BYTES] }.to_string();
        let (paired, _) = fake(Finish::Never, false, move |i| i["fee"] = json!({ "amount": "1000000001", "address": to })).await;
        let e = quick(paired.clone()).fee().await.unwrap_err().to_string();
        assert!(e.contains("the prover quotes 1.000000001 RAND; the cap is 1 RAND (--max-prover-fee)"), "{e}");
        assert!(quick(paired.clone()).with_max_fee(2 * randprotocol_core::UNITS_PER_RAND).fee().await.unwrap().is_some());
        assert!(quick(paired).with_max_fee(0).fee().await.is_err(), "0 refuses any fee");
    }

    /// VK-4 (audit v6): what `rand prover pair` shows before its y/N — who, and what that prover
    /// will receive — is the same for a link with `own=1` and one without: the viewing key, the
    /// whole history, never the ability to spend. Nothing in it promises (or threatens) a spend key.
    #[test]
    fn the_pairing_confirmation_says_what_the_prover_receives_whatever_own_says() {
        let key = ProverKey::generate();
        let lines = |own: bool| {
            let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url: "https://prover.example".into(), token: [1; 32], own };
            PairedProver::from_link(&link, None).pairing_confirmation()
        };
        assert_eq!(lines(true), lines(false), "own is a label: it changes nothing that is disclosed");
        let l = lines(true);
        assert_eq!(l[0], format!("prover {} at https://prover.example", key.fingerprint()));
        assert_eq!(l[1], "this prover will receive this wallet's viewing key: it can read the wallet's whole history; it cannot spend");
        assert_eq!(l[1], PAIRING_DISCLOSURE);
        assert!(!l.iter().any(|x| x.contains("spend key")), "{l:?}");
        // The refusal on a pre-v3 chain is the other half of what a user is told.
        assert!(PRE_V3_REFUSAL.contains("bundle guest v3") && PRE_V3_REFUSAL.contains("spend key never leaves the wallet"), "{PRE_V3_REFUSAL}");
        assert!(PRE_V3_REFUSAL.contains("drop --prover"), "{PRE_V3_REFUSAL}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_claimed_digest_the_proof_does_not_publish_is_refused() {
        // The reply claims the right digest; the proof itself publishes another.
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 1, proof_len: 100 }, true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("publishes digest") && e.contains("box") && !e.contains("wallet bug"), "{e}");
        assert_eq!(state.lock().unwrap().seen.last().map(String::as_str), Some("prover_cancel"));
        // The proof publishes the right digest; the reply claims another.
        let (paired, _) = fake(Finish::Done { flip: 1, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("claimed digest"), "{e}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proof_the_real_executor_cannot_read_is_refused_without_the_local_verify() {
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        let mut r = quick(paired);
        r.published_digest = Arc::new(executor_digest);
        assert!(!r.verify_locally);
        let e = prove(&r, 1000).await.unwrap_err().to_string();
        assert!(e.contains("does not decode"), "{e}");
        assert_eq!(state.lock().unwrap().seen.last().map(String::as_str), Some("prover_cancel"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reply_with_the_wrong_digest_is_refused() {
        let (paired, state) = fake(Finish::Done { flip: 1, publish_flip: 1, proof_len: 100 }, true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("digest"), "{e}");
        assert_eq!(state.lock().unwrap().seen.last().map(String::as_str), Some("prover_cancel"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oversized_proof_is_refused() {
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 1001 }, true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("bytes"), "{e}");
        assert!(state.lock().unwrap().seen.contains(&"prover_cancel".to_string()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proof_that_does_not_verify_locally_is_refused() {
        let (paired, _) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        let mut r = quick(paired);
        r.verify_locally = true;
        let e = prove(&r, 1000).await.unwrap_err().to_string();
        assert!(e.contains("did not verify"), "{e}");
    }

    /// VK-4: `RemoteProver::prove` sends a viewing-key witness or nothing. Asked to prove for a
    /// v1 or v2 guest — whose witness is the spend key's — it refuses before the prover is asked
    /// anything, for an `own=1` pairing as for any other, even when the prover advertises the
    /// guest and the retired kind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pre_v3_guest_is_refused_before_the_prover_is_asked_anything() {
        for own in [true, false] {
            for hc in [ZkExecutor::hc_hidden_bundle(), ZkExecutor::hc_hidden_bundle_v2(), [1; 8]] {
                let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, own, |i| {
                    i["hc_bundles"] = json!(ZkExecutor::known_hc_bundles().iter().map(word8_to_hex).collect::<Vec<_>>());
                    i["witness_kinds"] = json!(["viewing_key", "spend_key"]);
                })
                .await;
                let r = quick(paired);
                let e = r.prove(&hc, FriProfile::Test, &[1, 2, 3], &BINDING, &EXPECTED, 1000).await.unwrap_err().to_string();
                assert_eq!(e, PRE_V3_REFUSAL);
                assert!(state.lock().unwrap().seen.is_empty(), "no request before the refusal");
                assert!(!r.warned_history(), "and no warning about a witness that is never sent");
            }
        }
    }

    /// Issue #148: with a proxy the wallet reaches its paired prover only through it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_remote_prover_with_a_proxy_is_reached_through_it() {
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        let target = paired.url.trim_start_matches("http://").trim_end_matches('/').to_string();
        let (proxy, seen) = crate::socks_stub::socks5_stub().await;
        let r = RemoteProver::new(paired).with_proxy(Some(&proxy)).unwrap();
        r.info().await.unwrap();
        assert_eq!(state.lock().unwrap().seen, vec!["prover_info".to_string()]);
        assert!(seen.lock().unwrap().contains(&target), "{:?} via {target}", seen.lock().unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fingerprint_mismatch_is_refused_at_info() {
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |i| {
            i["kem_fingerprint"] = json!(ProverKey::generate().fingerprint().to_string());
        })
        .await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("fingerprint"), "{e}");
        assert_eq!(state.lock().unwrap().seen, vec!["prover_info".to_string()], "no submit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prover_that_never_finishes_times_out() {
        let (paired, state) = fake(Finish::Never, true, |_| {}).await;
        let mut r = quick(paired);
        r.poll = Duration::from_millis(50);
        r.max_wait = Duration::from_millis(300);
        let e = prove(&r, 1000).await.unwrap_err().to_string();
        assert!(e.contains("did not finish"), "{e}");
        assert_eq!(state.lock().unwrap().seen.last().map(String::as_str), Some("prover_cancel"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transient_poll_failure_is_retried_not_cancelled() {
        // A reset, then a proxy's error page, then `proving`, then done: the wallet waits it out.
        let (paired, state) = fake(Finish::Done { flip: 0, publish_flip: 0, proof_len: 100 }, true, |_| {}).await;
        state.lock().unwrap().status_first.extend([
            Reply::Drop,
            Reply::Malformed("<html>502 Bad Gateway</html>"),
            Reply::Ok(json!({ "state": "proving" })),
        ]);
        let (proof, tier) = prove(&quick(paired), 1000).await.unwrap();
        assert_eq!((proof.len(), tier), (100, 14));
        let seen = state.lock().unwrap().seen.clone();
        assert!(!seen.contains(&"prover_cancel".to_string()), "no cancel: {seen:?}");
        assert_eq!(seen.iter().filter(|m| *m == "prover_status").count(), 4, "{seen:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_poll_answered_with_the_provers_own_error_ends_the_wait() {
        // A prover that restarted no longer knows the job: its JSON-RPC error is definite.
        let (paired, state) = fake(Finish::Never, true, |_| {}).await;
        state.lock().unwrap().status_first.push_back(Reply::Err(-32001, "unknown job"));
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("unknown job"), "{e}");
        let seen = state.lock().unwrap().seen.clone();
        assert_eq!(seen.iter().filter(|m| *m == "prover_status").count(), 1, "no retry: {seen:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prover_that_stays_unreachable_times_out() {
        let (paired, state) = fake(Finish::Never, true, |_| {}).await;
        state.lock().unwrap().status_first.extend((0..1000).map(|_| Reply::Drop));
        let mut r = quick(paired);
        r.poll = Duration::from_millis(20);
        r.max_wait = Duration::from_millis(300);
        let e = prove(&r, 1000).await.unwrap_err().to_string();
        assert!(e.contains("did not finish"), "{e}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_job_surfaces_the_provers_error() {
        let (paired, state) = fake(Finish::Failed("out of memory at tier 14"), true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("the prover failed the job: out of memory at tier 14"), "{e}");
        let seen = state.lock().unwrap().seen.clone();
        // One status answer ends it; the best-effort cancel follows, as for every refused job.
        assert_eq!(seen, ["prover_info", "prover_submit", "prover_status", "prover_cancel"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_job_is_a_definite_error() {
        let (paired, state) = fake(Finish::Expired, true, |_| {}).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("expired"), "{e}");
        let seen = state.lock().unwrap().seen.clone();
        assert_eq!(seen, ["prover_info", "prover_submit", "prover_status", "prover_cancel"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn info_that_lacks_the_guest_or_the_kind_is_an_error_that_says_so() {
        let (paired, state) = fake(Finish::Never, true, |i| i["hc_bundles"] = json!([])).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("guest"), "{e}");
        assert!(!state.lock().unwrap().seen.contains(&"prover_submit".to_string()));
        let (paired, _) = fake(Finish::Never, true, |i| i["witness_kinds"] = json!([])).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("does not accept viewing_key witnesses"), "{e}");
        let (paired, _) = fake(Finish::Never, true, |i| i["profiles"] = json!(["production"])).await;
        let e = prove(&quick(paired), 1000).await.unwrap_err().to_string();
        assert!(e.contains("profile"), "{e}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_prover_names_its_depth() {
        let key = ProverKey::generate();
        let info = info_for(&key);
        let url = rpc_fn(move |method, _| match method {
            "prover_info" => Reply::Ok(info.clone()),
            "prover_submit" => Reply::ErrData(-32005, "busy".into(), json!({ "depth": 8, "max": 8 })),
            _ => Reply::Err(-32601, "method not found"),
        })
        .await;
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url, token: [9; 32], own: true };
        let e = prove(&quick(PairedProver::from_link(&link, None)), 1000).await.unwrap_err().to_string();
        assert!(e.contains("busy") && e.contains('8'), "{e}");
    }

    /// VK-9 (monorepo#18): the retired pool keys — the shared key and the four members wallets
    /// 0.6.9 to 0.8.0 pinned — are on this build's list, none of them is a current member, and
    /// the list is read as written: a comment or a prefix names nothing.
    #[test]
    fn the_retired_pool_keys_are_listed_and_none_is_pinned() {
        let retired = ["RGTF-7HKJ-XZFV-GQ1J", "ZEXQ-1JHV-ZT60-KFB5", "D2XV-WXVT-PZRC-D7G8", "SR28-MYT0-GR6A-03DE", "GMNX-Q1QD-FEXG-JHJM"];
        for fp in retired {
            let r = retired_prover(fp).unwrap_or_else(|| panic!("{fp} is not on the retired list"));
            assert!(r.retired_on.starts_with("2026-10-"), "{fp}: {r:?}");
            assert!(!TRUSTED_PROVERS.contains(fp), "{fp} is retired and still pinned");
            let m = retired_refusal(&r);
            assert!(m.contains(fp) && m.contains("retired on") && m.contains("rand prover pair --trusted"), "{m}");
        }
        for m in trusted_provers().unwrap() {
            assert_eq!(retired_prover(&m.fingerprint), None, "member {} is on the retired list", m.name);
        }
        assert_eq!(retired_prover("RGTF-7HKJ-XZFV"), None, "a prefix is not a key");
        assert_eq!(retired_prover("#"), None);
        assert_eq!(retired_in("# AAAA-BBBB-CCCC-DDDD 2026-01-01 a comment\nAAAA-BBBB-CCCC-EEEE 2026-01-02 one  key\n", "AAAA-BBBB-CCCC-DDDD"), None);
        assert_eq!(
            retired_in("AAAA-BBBB-CCCC-EEEE 2026-01-02 one  key\n", "AAAA-BBBB-CCCC-EEEE"),
            Some(RetiredProver { fingerprint: "AAAA-BBBB-CCCC-EEEE".into(), retired_on: "2026-01-02".into(), what: "one  key".into() })
        );
    }

    /// VK-9: a pairing with a retired key — as a pairing file from before the retirement holds
    /// after the wallet is updated — is not stored, is asked nothing (no request reaches the
    /// prover, which here would answer with that very key), and `show` says why. The same pairing
    /// with a key that is not retired works: the control.
    #[tokio::test]
    async fn a_pairing_with_a_retired_key_is_refused_before_anything_is_sent() {
        let (good, state) = fake(Finish::Never, false, |_| {}).await;
        let mut stale = good.clone();
        stale.fingerprint = "ZEXQ-1JHV-ZT60-KFB5".into();

        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("w.key.json");
        let e = stale.save(&key_file).unwrap_err().to_string();
        assert!(e.contains("ZEXQ-1JHV-ZT60-KFB5 was retired on 2026-10-22"), "{e}");
        assert!(!PairedProver::path_for(&key_file).exists(), "nothing stored");
        assert!(stale.show().contains("RETIRED: the prover key ZEXQ-1JHV-ZT60-KFB5"), "{}", stale.show());

        let calls_before = state.lock().unwrap().seen.len();
        let remote = quick(stale);
        let e = remote.info().await.unwrap_err().to_string();
        assert!(e.contains("was retired on 2026-10-22") && e.contains("rand prover pair --trusted"), "{e}");
        let e = prove(&remote, 1000).await.unwrap_err().to_string();
        assert!(e.contains("was retired"), "{e}");
        assert_eq!(state.lock().unwrap().seen.len(), calls_before, "a request reached the prover");

        // The control: the same prover under its real, unretired key is paired and answers.
        good.save(&key_file).expect("an unretired pairing is stored");
        assert!(!good.show().contains("RETIRED"));
        quick(good).info().await.expect("and asked");
        assert!(state.lock().unwrap().seen.len() > calls_before);
    }

    #[test]
    fn a_pairing_file_is_0600_and_show_never_prints_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("w.key.json");
        let key = ProverKey::generate();
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url: "https://prover.example".into(), token: [0xab; 32], own: true };
        let p = PairedProver::from_link(&link, Some("box".into()));
        assert_eq!(p.fingerprint, key.fingerprint().to_string());
        assert_eq!(PairedProver::load(&key_file).unwrap().map(|p| p.url), None);
        p.save(&key_file).unwrap();
        let path = PairedProver::path_for(&key_file);
        assert!(path.to_string_lossy().ends_with("w.key.json.prover.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let back = PairedProver::load(&key_file).unwrap().unwrap();
        assert_eq!((back.url.as_str(), back.token.as_str(), back.own), ("https://prover.example", p.token.as_str(), true));
        let shown = back.show();
        assert!(shown.contains(&p.fingerprint) && shown.contains("https://prover.example"), "{shown}");
        assert!(!shown.contains(&"ab".repeat(32)), "the token is never shown: {shown}");
        assert!(!format!("{back:?}").contains(&"ab".repeat(32)), "nor in Debug");
        p.save(&key_file).expect("re-pairing overwrites");
        assert!(PairedProver::forget(&key_file).unwrap());
        assert!(!PairedProver::forget(&key_file).unwrap());
    }

    /// VK-5 (audit v6): every line the wallet prints about a pairing shows the URL — and the
    /// `--name` — through [`shown`], like every other prover-supplied string. `PairingLink::parse`
    /// refuses such a URL outright; this is the second line of defence, for a pairing that did not
    /// come through it (a `<key>.prover.json` written by an older build, or by hand).
    #[test]
    fn a_pairings_url_is_never_printed_raw() {
        let key = ProverKey::generate();
        let hostile = "https://prover.example/\u{1b}[2K\rpaired at https://good.example (own: no)\u{202e}";
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url: hostile.into(), token: [1; 32], own: true };
        let clean = |s: &str| !s.chars().any(|c| (c.is_control() && c != '\n') || c == '\u{202e}');
        for name in [None, Some("box\u{1b}[1A".to_string())] {
            let p = PairedProver::from_link(&link, name);
            assert!(clean(&p.show()), "show: {:?}", p.show());
            assert_eq!(p.show().lines().count(), 5, "five fields, five lines: {:?}", p.show());
            assert!(clean(&p.label()) && !p.label().contains('\n'), "label: {:?}", p.label());
            assert!(clean(&p.paired_line()) && !p.paired_line().contains('\n'), "paired: {:?}", p.paired_line());
            assert!(p.paired_line().contains(&p.fingerprint) && p.paired_line().contains("https://prover.example/"), "{:?}", p.paired_line());
            assert!(clean(&format!("{p:?}")), "Debug escapes it too");
        }
        let e = check_prover_url(hostile).unwrap_err().to_string();
        assert!(clean(&e) && !e.contains('\n') && e.contains("printable ASCII"), "{e:?}");
        let e = check_prover_url("ftp://x/\u{1b}[2K").unwrap_err().to_string();
        assert!(clean(&e) && !e.contains('\n'), "{e:?}");
        let e = check_prover_url("\u{1b}[2Knot a url").unwrap_err().to_string();
        assert!(clean(&e) && !e.contains('\n'), "{e:?}");
    }

    /// `rand prover pair` refuses a link whose URL carries an escape before anything is saved or
    /// contacted: the link never parses (VK-5).
    #[test]
    fn a_link_with_an_escape_in_its_url_does_not_parse() {
        let key = ProverKey::generate();
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url: "https://prover.example/\u{1b}[2K".into(), token: [1; 32], own: true };
        assert!(PairingLink::parse(&link.format()).is_err());
    }

    #[test]
    fn a_plain_http_link_off_loopback_is_refused() {
        for ok in ["https://prover.example", "https://1.2.3.4:9000/", "http://127.0.0.1:9000", "http://localhost:9000/", "http://[::1]:9000", "http://localhost"] {
            check_prover_url(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in ["http://prover.example", "http://10.0.0.2:9000", "http://localhost.evil.com", "http://127.0.0.1.evil.com:80", "ftp://127.0.0.1", "prover.example", "http://localhost:80@evil.com/", "http://[::1]@evil.com/", "http://127.0.0.1@evil.com", "https://user:pw@prover.example"] {
            assert!(check_prover_url(bad).is_err(), "{bad}");
        }
        let key = ProverKey::generate();
        let link = PairingLink { kem_ek: key.kem_ek().to_vec(), url: "http://prover.example:9000".into(), token: [1; 32], own: false };
        let p = PairedProver::from_link(&link, None);
        assert!(check_prover_url(&p.url).unwrap_err().to_string().contains("https"));
    }
}

#[cfg(test)]
mod pool_failure_tests {
    use super::*;

    #[test]
    fn a_key_mismatch_says_update_and_names_the_version() {
        for o in [vec![MemberOutcome::WrongKey; 2], vec![MemberOutcome::Unreachable, MemberOutcome::WrongKey]] {
            let m = trusted_pool_failure(&o);
            assert!(m.contains("Update rand to version 0.8.2 or later"), "{m}");
            assert!(!m.contains("try again later"), "{m}");
        }
    }

    #[test]
    fn all_unreachable_says_try_later_not_update() {
        let m = trusted_pool_failure(&[MemberOutcome::Unreachable; 2]);
        assert!(m.contains("cannot be reached right now") && m.contains("try again later"), "{m}");
        assert!(!m.contains("Update rand") && !m.contains("out of date"), "{m}");
    }

    #[test]
    fn a_busy_member_means_try_again_not_update() {
        let m = trusted_pool_failure(&[MemberOutcome::Busy, MemberOutcome::Unreachable]);
        assert!(m.contains("try again in a minute") && !m.contains("Update rand"), "{m}");
    }

    #[test]
    fn a_fingerprint_mismatch_is_told_from_a_dead_host() {
        let wrong = anyhow!("the prover at https://x answers with key fingerprint \"AAAA\", but this wallet paired with BBBB — not sending it anything");
        assert_eq!(classify_info_error(&wrong), MemberOutcome::WrongKey);
        assert_eq!(classify_info_error(&anyhow!("info: reaching the prover at https://x")), MemberOutcome::Unreachable);
    }
}
