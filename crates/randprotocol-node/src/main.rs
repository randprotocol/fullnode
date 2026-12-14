use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use libp2p::Multiaddr;
use randprotocol_client::wallet;
use randprotocol_client::RpcClient;
use randprotocol_core::genesis::{EnvelopeHex, Genesis, GenesisNote, GenesisOpening, GenesisValidator, TokensConfig};
use randprotocol_core::notes::{word8_to_hex, Envelope, EnvelopeFormat, ShieldedAddress};
use randprotocol_core::types::actions::{
    admit_validator_message, registration_message_v2, set_rand_price_message, AggregatorRegistration, Registration,
};
use randprotocol_zkvm::machine::FriProfile;
use randprotocol_core::{format_amount, parse_amount};
use randprotocol_core::{Keypair, PublicKey, UNITS_PER_RAND};
use randprotocol_node::constraint_set;
use randprotocol_node::keyfile::{load_keypair, KeyFile};
use randprotocol_node::node::{self, NodeConfig};
use randprotocol_node::storage::{Storage, VerifyMode};
use randprotocol_node::hosted_prover::{self, HostedProver};
use randprotocol_zkvm::executor::ZkExecutor;
use randprotocol_zkvm::notes::{Note, SpendKey};
use randprotocol_zkvm::viewing::TxKey;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// One genesis deposit note: `amount` units owned by the shielded address `addr`.
///
/// The note carries fresh commitment randomness, so writing the same allocation twice produces
/// two different notes with two different genesis hashes. That used to be the whole privacy
/// story: a deterministic `r` would let anyone confirm a guess at who a genesis note pays and how
/// much it holds, simply by recomputing the commitment. It no longer is — core I-2 (chain 14)
/// makes this command always write the note's opening (`pk`, `time`, `r`) beside `cm` and
/// `amount`, required on any chain with a `tokens` section, so who a genesis note pays and its
/// amount are public by design once the file is published; only *when* and into what it is later
/// spent stays private. A genesis file is written once and its hash is fixed from then on.
fn deposit_note(addr: &str, amount: u64, format: EnvelopeFormat) -> Result<GenesisNote> {
    alloc_note(addr, amount, 0, format)
}

/// [`deposit_note`] at any asset: 0 is RAND, a non-zero `asset` the registry index of a bridged
/// token the genesis lists (`rand-node alloc-note --asset`). `from` is the zero word at every
/// asset — the note `Genesis::build` recomputes, and the deposit commitment a `BridgeAttest`
/// would append for the same token.
/// `alloc-note --amount` in base units: RAND's nine decimals at asset 0, a bridged token's
/// `BRIDGE_DECIMALS` (eight) at any other index. One scale for both put 10 zUSD at 10^10 units.
fn alloc_note_units(amount: &str, asset: u32) -> Result<u64> {
    let rand_units = parse_amount(amount)?;
    if asset == 0 {
        return Ok(rand_units);
    }
    let shift = 10u64.pow(randprotocol_core::types::TOKEN_DECIMALS - u32::from(randprotocol_core::ledger::tokens::BRIDGE_DECIMALS));
    anyhow::ensure!(rand_units % shift == 0, "{amount} has more than eight decimals, a bridged token's precision");
    Ok(rand_units / shift)
}

/// `rand-node alloc-note`: the amount in its display units, sealed in the envelope format the
/// genesis's `envelope_bytes` names (`--envelope-bytes`), legacy when it names none.
fn alloc_note_cmd(to: &str, amount: &str, asset: u32, envelope_bytes: Option<u32>) -> Result<GenesisNote> {
    let amount = alloc_note_units(amount, asset)?;
    alloc_note(to, amount, asset, EnvelopeFormat::for_chain(envelope_bytes))
}

/// The gas section's one-line summary, printed by `genesis` and `init` alike (design
/// 2026-09-28 §4.2, §4.3, §7.1): `gas: none` on a chain without one.
fn gas_summary(g: Option<&randprotocol_core::gas::GasConfig>) -> String {
    match g {
        None => "gas: none".to_string(),
        Some(g) => {
            let dynamic = match &g.dynamic {
                None => "off".to_string(),
                Some(d) => format!(
                    "target {} B / {} gas, adjust {} bps, floor {}/{}, ceiling {}/{}, byte load {}",
                    d.target_block_bytes,
                    d.target_block_gas,
                    d.adjust_bps,
                    d.min_gas_price,
                    d.min_byte_price,
                    d.max_gas_price.map_or("none".to_string(), |m| m.to_string()),
                    d.max_byte_price.map_or("none".to_string(), |m| m.to_string()),
                    if d.byte_load.is_some() { "paying" } else { "all" },
                ),
            };
            format!(
                "gas: price {}/gas, {}/KiB, bundle limit {}, dynamic: {dynamic}",
                g.gas_price, g.byte_price, g.bundle_gas_limit
            )
        }
    }
}

fn alloc_note(addr: &str, amount: u64, asset: u32, format: EnvelopeFormat) -> Result<GenesisNote> {
    let to = ShieldedAddress::parse(addr).with_context(|| format!("{addr} is not a shielded address"))?;
    seal_deposit(&to, &Note::new(to.pk, [0; 8], amount, asset, 0), format)
}

/// Seal an already-built deposit note to its owner, in the chain's envelope `format`
/// (`EnvelopeFormat::for_chain(genesis.envelope_bytes)`, spec 2026-09-26 §2.4).
///
/// Sealed under a throwaway sender key, exactly as a faucet mint is — a genesis has no identity
/// to keep an outgoing-viewing record for, and the key is dropped before this returns, so only
/// the holder of the owner's spend key can ever open the note. The envelope does not enter the
/// genesis hash (which binds the commitment and the amount), so its randomness is free. No
/// memo: a genesis alloc has no sender to write one for.
fn seal_deposit(to: &ShieldedAddress, note: &Note, format: EnvelopeFormat) -> Result<GenesisNote> {
    let throwaway = SpendKey::random().viewing_key();
    let envelope = randprotocol_zkvm::address::seal_note_as(format, &throwaway, to, note, &TxKey::random(), "")
        .map_err(|e| anyhow::anyhow!("sealing a note to {}: {e}", to.to_string()))?;
    Ok(GenesisNote {
        cm: word8_to_hex(&note.commitment()),
        envelope: EnvelopeHex::from_envelope(&envelope),
        amount: note.amount,
        // Core I-2: what the commitment opens to. `from` is not written down — `Genesis::build`
        // recomputes the commitment with `from` zero at the note's `asset` (0, RAND, is left out
        // of the file), which is what makes an alloc note auditable as the asset and amount it
        // declares rather than an opaque leaf.
        // Required on any chain with a `tokens` section; emitted always, so a file cut with this
        // build is verifiable whatever section it ends up carrying.
        opening: Some(GenesisOpening {
            pk: word8_to_hex(&note.pk),
            time: note.time,
            r: word8_to_hex(&note.r),
            asset: note.asset,
        }),
    })
}

/// The note a `withdraw` pays and the envelope that opens it, sealed to `payout` under a
/// throwaway sender key — the same shape a genesis deposit uses (see [`seal_deposit`]), in the
/// chain's envelope `format` (its caller reads `rand_getLimits`' `envelope_bytes`; absent on an
/// older node, `EnvelopeFormat::for_chain` falls back to `Legacy`).
///
/// `amount` is what the note is worth, i.e. the withdrawal less the bundle base. The chain never
/// sees this note: it recomputes the commitment from the action's public fields
/// (`ledger::staking::withdraw_note`), so these five fields have to be exactly the five the ledger
/// hashes, or the withdraw pays a note whose envelope opens to nothing the payee can use. That
/// agreement is what `the_cli_withdraw_note_is_the_note_the_ledger_derives` pins. No memo: none of
/// `withdraw`, `withdraw-aggregator` or `aggregate` has a memo to write.
fn sealed_withdraw_note(payout: &ShieldedAddress, amount: u64, time: u32, format: EnvelopeFormat) -> Result<(Note, Envelope)> {
    let note = Note::new(payout.pk, [0; 8], amount, 0, time);
    let throwaway = SpendKey::random().viewing_key();
    let envelope = randprotocol_zkvm::address::seal_note_as(format, &throwaway, payout, &note, &TxKey::random(), "")
        .map_err(|e| anyhow::anyhow!("sealing the payout note: {e}"))?;
    Ok((note, envelope))
}

/// `sealed_withdraw_note`'s format, read off the live chain: one `rand_getLimits` call (cached by
/// `rpc` itself, task 7) for its `envelope_bytes` field. A node old enough to have no such
/// method, or whose reply carries no such field (it predates the genesis field), leaves
/// `envelope_bytes` at `None` — the same input that makes `EnvelopeFormat::for_chain` answer
/// `Legacy` for a chain that never declared one at all, so `withdraw`, `aggregator withdraw` and
/// `aggregate` all fall back the same way. `chain_id` is the transaction's own: on a chain pinned
/// as pre-`envelope_bytes` the node's memo claim is not believed (issue #64,
/// `randprotocol_client::LEGACY_ENVELOPE_CHAIN_IDS`).
async fn envelope_format(rpc: &RpcClient, chain_id: u64) -> Result<EnvelopeFormat> {
    rpc.envelope_format(chain_id).await
}

/// The `--aggregation` flag: `<bond RAND>,<max_covers>,<subsidy_base RAND>,<halving_blocks>,<window>`.
/// The admitted shapes ride separately (`--admitted-shape`), so this is exactly the genesis
/// section's other five fields (spec §2.3).
fn parse_aggregation_config(spec: &str) -> Result<randprotocol_core::ledger::aggregation::AggregationConfig> {
    let parts: Vec<&str> = spec.split(',').collect();
    let [bond, max_covers, subsidy_base, halving_blocks, window] = parts.as_slice() else {
        anyhow::bail!("--aggregation takes <bond>,<max_covers>,<subsidy_base>,<halving_blocks>,<window>, got {spec}");
    };
    Ok(randprotocol_core::ledger::aggregation::AggregationConfig {
        bond: parse_amount(bond)?,
        max_covers: max_covers.parse().with_context(|| format!("max_covers: {max_covers}"))?,
        subsidy_base: parse_amount(subsidy_base)?,
        halving_blocks: halving_blocks.parse().with_context(|| format!("halving_blocks: {halving_blocks}"))?,
        window: window.parse().with_context(|| format!("window: {window}"))?,
        admitted_shapes: Vec::new(),
    })
}

/// One `--admitted-shape`: `<profile>,<tier>,<program>,<input>,<keccak>,<sha256>,<public>,
/// <mem>,<hc hex>,<program digest hex>` — the declared shape of every coverable bundle and the
/// aggregate program's digest for it (spec §2.3). The digest is the four words as 16 lowercase
/// hex chars each, concatenated — the circuits docs' own spelling.
fn parse_admitted_shape(spec: &str) -> Result<randprotocol_core::ledger::aggregation::AdmittedShape> {
    use randprotocol_core::ledger::aggregation::AdmittedShape;
    use randprotocol_core::types::{DeclaredShape, FriProfile};
    let parts: Vec<&str> = spec.split(',').collect();
    let [profile, tier, program, input, keccak, sha256, public, mem, hc, digest] = parts.as_slice() else {
        anyhow::bail!(
            "--admitted-shape takes <profile>,<tier>,<program>,<input>,<keccak>,<sha256>,<public>,<mem>,<hc>,<digest>, got {spec}"
        );
    };
    let profile = match *profile {
        "test" => FriProfile::Test,
        "production" => FriProfile::Production,
        other => anyhow::bail!("--admitted-shape's profile is test or production, got {other}"),
    };
    let u8_of = |name: &str, v: &str| v.parse::<u8>().with_context(|| format!("--admitted-shape's {name}: {v}"));
    let hc_bytes = hex::decode(hc).with_context(|| format!("--admitted-shape's hc is not hex: {hc}"))?;
    if hc_bytes.len() != 32 {
        anyhow::bail!("--admitted-shape's hc must be 32 bytes (64 hex chars), got {}", hc_bytes.len());
    }
    let hc = randprotocol_core::Hash(hc_bytes.try_into().expect("length checked above"));
    let digest_bytes = hex::decode(digest).with_context(|| format!("--admitted-shape's digest is not hex: {digest}"))?;
    if digest_bytes.len() != 32 {
        anyhow::bail!("--admitted-shape's digest must be four 16-hex words (64 hex chars, 32 bytes), got {}", digest_bytes.len());
    }
    let mut words = [0u64; 4];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u64::from_str_radix(&digest[16 * i..16 * i + 16], 16)
            .with_context(|| format!("--admitted-shape's digest word {i}: {digest}"))?;
    }
    Ok(AdmittedShape {
        shape: DeclaredShape {
            profile,
            tier: u8_of("tier", tier)?,
            program_log_height: u8_of("program", program)?,
            input_log_height: u8_of("input", input)?,
            keccak_log_height: u8_of("keccak", keccak)?,
            sha256_log_height: u8_of("sha256", sha256)?,
            public_log_height: u8_of("public", public)?,
            mem_log_height: u8_of("mem", mem)?,
        },
        hc,
        aggregate_program_digest: words,
    })
}

/// One `--validator key,stake,payout` triple. The three fields travel together because they are
/// one register entry (spec §8): three parallel repeatable flags would silently pair the wrong
/// stake with the wrong key the moment one of them was left out.
fn parse_genesis_validator(spec: &str) -> Result<GenesisValidator> {
    let parts: Vec<&str> = spec.split(',').collect();
    let [key, stake, payout] = parts.as_slice() else {
        anyhow::bail!("--validator takes <key file or hex public key>,<stake in RAND>,<payout rand1…>, got {spec}");
    };
    let public_key = if PathBuf::from(key).exists() {
        load_keypair(&PathBuf::from(key))?.public_key().clone()
    } else {
        PublicKey::from_hex(key).with_context(|| format!("{key} is neither a key file nor a hex public key"))?
    };
    let stake = parse_amount(stake).with_context(|| format!("{stake} is not an amount in RAND"))?;
    ShieldedAddress::parse(payout).with_context(|| format!("{payout} is not a shielded address"))?;
    // `Genesis::build` is what refuses a stake below the minimum; saying so here too means the
    // operator hears it before a genesis hash has been printed anywhere.
    anyhow::ensure!(
        stake >= randprotocol_core::ledger::staking::MIN_STAKE,
        "stake {} RAND is below the staking minimum of {} RAND",
        format_amount(stake),
        format_amount(randprotocol_core::ledger::staking::MIN_STAKE)
    );
    Ok(GenesisValidator { public_key, stake: stake as u128, payout: (*payout).to_string() })
}


/// This validator's row of the register, as `rand_getValidators` reports it: the nonce its
/// next signed action must carry, and the payout address a withdraw pays to. A node that is not
/// in the register has nothing to sign yet — it has to be bonded in first.
async fn register_row(rpc: &RpcClient, me: &randprotocol_core::Address) -> Result<(u64, ShieldedAddress)> {
    let rows = rpc.validators().await?;
    let want = me.to_base58();
    let row = rows
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["address"].as_str() == Some(want.as_str())))
        .with_context(|| format!("{want} is not in the validator register; bond it in first (`rand-node register`)"))?;
    let nonce = row["nonce"].as_u64().context("the node's getValidators reply has no nonce")?;
    let payout = row["payout"].as_str().context("the node's getValidators reply has no payout address")?;
    let payout = ShieldedAddress::parse(payout).map_err(|e| anyhow::anyhow!("register payout address: {e}"))?;
    Ok((nonce, payout))
}

/// `rand-node beacon …`: the validator's beacon seed file and its commitment on the chain.
async fn beacon_cmd(cmd: BeaconCmd) -> Result<()> {
    use randprotocol_node::beacon::{seed_path, SeedFile};
    match cmd {
        BeaconCmd::Init { datadir, key, chain_id, links } => {
            let kp = load_keypair(&key)?;
            let path = seed_path(&datadir);
            let entry = SeedFile::create(&path, chain_id, &kp.address(), links)?;
            eprintln!(
                "wrote {} (secret; chain {chain_id}, validator {}, {links} links). Never copy it to another host. Commitment:",
                path.display(),
                kp.address()
            );
            println!("{}", entry.commitment);
        }
        BeaconCmd::Commitment { datadir } => {
            let file = SeedFile::read(&seed_path(&datadir))?;
            // Walked from the seed, so a file that is not this validator's is said here.
            file.chains()?;
            eprintln!("chain {}, validator {}, {} chain(s); newest commitment:", file.chain_id, file.validator, file.seeds.len());
            println!("{}", file.newest_commitment().context("the seed file holds no seed")?);
        }
        BeaconCmd::Recommit { datadir, links, staking } => {
            let kp = load_keypair(&staking.key)?;
            let rpc = RpcClient::new(staking.rpc.clone());
            let chain_id = rpc.chain_id().await?;
            let genesis = rpc.genesis_hash().await?;
            let state = rpc.call("rand_getBeacon", serde_json::json!([kp.address().to_base58()])).await?;
            anyhow::ensure!(state["enabled"].as_bool() == Some(true), "this chain has no randomness beacon (genesis `beacon`)");
            let nonce = state["validators"][0]["nonce"].as_u64().map_or(1, |n| n + 1);
            let delay = state["commit_delay_blocks"].as_u64().unwrap_or(0);
            // The seed is on disk, flushed, before the commitment leaves this machine.
            let entry = SeedFile::append(&seed_path(&datadir), chain_id, &kp.address(), links)?;
            let commitment: [u8; 32] =
                hex::decode(&entry.commitment).ok().and_then(|b| b.try_into().ok()).context("the new commitment is not 32 bytes")?;
            let message = randprotocol_core::types::actions::beacon_commit_message(&genesis, &commitment, nonce);
            let action = randprotocol_core::Action::BeaconCommit {
                validator: kp.address(),
                commitment,
                nonce,
                signature: kp.sign(message.as_bytes()),
            };
            eprintln!(
                "new seed chain of {links} links written to {}; it is in force {delay} blocks after the commit's block, at this validator's next block",
                seed_path(&datadir).display()
            );
            submit_staking(&staking, chain_id, action, &format!("beacon commit {} at nonce {nonce}", entry.commitment)).await?;
        }
        BeaconCmd::Status { datadir, rpc } => {
            let file = SeedFile::read(&seed_path(&datadir))?;
            let chains = file.chains()?;
            let client = RpcClient::new(rpc);
            let chain_id = client.chain_id().await?;
            anyhow::ensure!(chain_id == file.chain_id, "the seed file is chain {}'s and the node is on chain {chain_id}", file.chain_id);
            let state = client.call("rand_getBeacon", serde_json::json!([file.validator])).await?;
            anyhow::ensure!(state["enabled"].as_bool() == Some(true), "this chain has no randomness beacon (genesis `beacon`)");
            let row = &state["validators"][0];
            let word = |v: &serde_json::Value| -> Option<[u8; 32]> { hex::decode(v.as_str()?).ok()?.try_into().ok() };
            // How many reveals a seed in the file has left for `c` (the newest chain first).
            let left = |c: &[u8; 32]| chains.iter().rev().find_map(|s| s.reveal_for(c)).map(|(_, n)| n);
            println!("validator {} on chain {chain_id} at height {}; beacon value {}", file.validator, state["height"], state["value"].as_str().unwrap_or("?"));
            if let Some(p) = row.get("pending").filter(|p| !p.is_null()) {
                let opens = word(&p["commitment"]).and_then(|c| left(&c));
                println!(
                    "pending commitment {} activates at height {}: {}",
                    p["commitment"].as_str().unwrap_or("?"),
                    p["activates_at"],
                    opens.map_or("NO seed in the file opens it".to_string(), |n| format!("the seed file opens it, {n} reveals"))
                );
            }
            match word(&row["due"]) {
                None => anyhow::bail!("no commitment in force for this validator: it misses its slots (run `rand-node beacon recommit`, then wait out the commit delay)"),
                Some(due) => match left(&due) {
                    Some(n) => println!("commitment in force {}: the seed file opens it; remaining reveals: {n}", hex::encode(due)),
                    None => anyhow::bail!(
                        "commitment in force {}: NO seed in the file opens it — this validator misses its slots (run `rand-node beacon recommit`)",
                        hex::encode(due)
                    ),
                },
            }
        }
    }
    Ok(())
}

/// Submit a bundle-less validator-signed action and report where it landed.
///
/// There is nothing to prove and nothing to pay: the action is signed by the node's own key and
/// the register's nonce is its replay protection, so the transaction is the action alone.
async fn submit_staking(args: &StakingArgs, chain_id: u64, action: randprotocol_core::Action, what: &str) -> Result<()> {
    let rpc = RpcClient::new(args.rpc.clone());
    let tx = randprotocol_core::Transaction { chain_id, bundle: None, action };
    let hash = rpc.send_transaction(&tx).await?;
    if args.no_wait {
        println!("submitted {what} {hash}");
        return Ok(());
    }
    let receipt = rpc.wait_for_transaction(&hash, wallet::COMMIT_TIMEOUT).await?;
    println!("submitted {what} {hash}\n  committed in block {}", receipt.height);
    Ok(())
}

/// The candidate an `admit` command names (audit v6, STAKE-2), in any of the forms an operator
/// has to hand: the validator public key in hex (`rand-node address` prints it), the
/// registration blob `rand-node register` prints (the candidate's key is inside it), or a file
/// holding either — the last whitespace-separated word of the file, so the two lines `register`
/// prints can be saved as they are.
fn parse_candidate(spec: &str) -> Result<PublicKey> {
    let text = std::fs::read_to_string(spec).unwrap_or_else(|_| spec.to_string());
    let word = text.split_whitespace().last().context("--candidate is empty")?;
    let word = word.strip_prefix("0x").unwrap_or(word);
    if let Ok(key) = PublicKey::from_hex(word) {
        return Ok(key);
    }
    let bytes = hex::decode(word)
        .map_err(|_| anyhow::anyhow!("--candidate is neither a validator public key in hex, a registration blob, nor a file holding one"))?;
    let registration = Registration::decode(&bytes)
        .map_err(|_| anyhow::anyhow!("--candidate is hex, but neither a validator public key (a Dilithium2 key is {} bytes) nor a registration blob", randprotocol_core::crypto::PUBLIC_KEY_LEN))?;
    anyhow::ensure!(
        registration.public_key.scheme().is_some(),
        "the registration's key is not a validator public key"
    );
    Ok(registration.public_key)
}

/// One validator's vote to admit `candidate` on the chain of `genesis`, as the line `admit sign`
/// prints and `admit submit --signature` reads: `<voter public key hex>:<signature hex>`.
#[cfg(test)]
fn admit_vote_line(voter: &Keypair, genesis: &randprotocol_core::Hash, candidate: &PublicKey) -> String {
    admit_vote_line_for(voter, genesis, candidate, None)
}

/// The message an `admit` vote signs: the admission of `candidate`, or — with `ceiling` (v0.8.11,
/// monorepo #94) — the `AdmitStake` raising its stake ceiling to `ceiling` units.
fn admit_message(genesis: &randprotocol_core::Hash, candidate: &PublicKey, ceiling: Option<u64>) -> randprotocol_core::Hash {
    match ceiling {
        None => admit_validator_message(genesis, &candidate.address()),
        Some(c) => randprotocol_core::types::actions::admit_stake_message(genesis, &candidate.address(), c),
    }
}

/// [`admit_vote_line`], or with `ceiling` a vote for the `AdmitStake` of that ceiling.
fn admit_vote_line_for(voter: &Keypair, genesis: &randprotocol_core::Hash, candidate: &PublicKey, ceiling: Option<u64>) -> String {
    let signature = voter.sign(admit_message(genesis, candidate, ceiling).as_bytes());
    format!("{}:{}", voter.public_key().to_hex(), hex::encode(signature.as_bytes()))
}

/// The `AdmitValidator` action over `lines` (each an [`admit_vote_line`]): every vote checked
/// against this chain's admission message before anything is sent — a vote signed for another
/// genesis or another candidate is named here rather than refused by the node — a voter listed
/// once, and the votes in the ascending voter order the ledger requires.
#[cfg(test)]
fn admit_action(genesis: &randprotocol_core::Hash, candidate: &PublicKey, lines: &[String]) -> Result<randprotocol_core::Action> {
    admit_action_for(genesis, candidate, lines, None)
}

/// [`admit_action`], or with `ceiling` the `AdmitStake` raising `candidate`'s stake ceiling.
fn admit_action_for(genesis: &randprotocol_core::Hash, candidate: &PublicKey, lines: &[String], ceiling: Option<u64>) -> Result<randprotocol_core::Action> {
    let message = admit_message(genesis, candidate, ceiling);
    let mut signatures = Vec::with_capacity(lines.len());
    for line in lines {
        let (key, sig) = line.trim().split_once(':').context("a --signature is `<voter public key hex>:<signature hex>`, as `admit sign` prints it")?;
        let key = PublicKey::from_hex(key).map_err(|e| anyhow::anyhow!("a --signature's voter key: {e}"))?;
        let sig = randprotocol_core::Signature::from_bytes(&hex::decode(sig).context("a --signature's signature is not hex")?)
            .map_err(|e| anyhow::anyhow!("the vote by {}: {e}", key.address()))?;
        anyhow::ensure!(
            key.verify(message.as_bytes(), &sig),
            "the vote by {} is not a signature over this chain's admission of {} (another genesis hash, another candidate or another --ceiling?)",
            key.address(),
            candidate.address()
        );
        signatures.push((key, sig));
    }
    signatures.sort_by_key(|(key, _)| key.address());
    if let Some(w) = signatures.windows(2).find(|w| w[0].0.address() == w[1].0.address()) {
        anyhow::bail!("validator {} votes twice; list each vote once", w[0].0.address());
    }
    Ok(match ceiling {
        None => randprotocol_core::Action::AdmitValidator { candidate: candidate.clone(), signatures },
        Some(ceiling) => randprotocol_core::Action::AdmitStake { validator: candidate.address(), ceiling, signatures },
    })
}

/// A RAND/USD price in dollars (`0.15`, `2`, `0.000001`) as micro-dollars per RAND — at most six
/// decimals, never 0. `--price` of the `price` commands.
fn parse_usd_micros(spec: &str) -> Result<u64> {
    let spec = spec.trim().trim_start_matches('$');
    let (whole, frac) = spec.split_once('.').unwrap_or((spec, ""));
    anyhow::ensure!(
        !(whole.is_empty() && frac.is_empty()) && whole.bytes().all(|b| b.is_ascii_digit()) && frac.bytes().all(|b| b.is_ascii_digit()),
        "--price {spec:?} is not a dollar amount like 0.15"
    );
    anyhow::ensure!(frac.len() <= 6, "--price {spec:?} has more than six decimals (the price is in micro-dollars)");
    let whole: u64 = if whole.is_empty() { 0 } else { whole.parse().context("--price: the dollars do not fit")? };
    let frac: u64 = format!("{frac:0<6}").parse().unwrap_or(0);
    let micros = whole.checked_mul(1_000_000).and_then(|w| w.checked_add(frac)).context("--price does not fit in micro-dollars")?;
    anyhow::ensure!(micros > 0, "--price must be greater than 0");
    Ok(micros)
}

/// Micro-dollars as dollars, for what the `price` commands print: `150000` → `0.15`.
fn format_usd_micros(micros: u64) -> String {
    let frac = format!("{:06}", micros % 1_000_000);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { format!("{}", micros / 1_000_000) } else { format!("{}.{frac}", micros / 1_000_000) }
}

/// One validator's vote to set the chain's RAND price to `price` micro-dollars at update `nonce`
/// (`fees.usd_subsidy`), as the line `price sign` prints and `price submit --signature` reads:
/// `<voter public key hex>:<signature hex>` — the admission vote's line.
fn price_vote_line(voter: &Keypair, genesis: &randprotocol_core::Hash, price: u64, nonce: u64) -> String {
    let signature = voter.sign(set_rand_price_message(genesis, price, nonce).as_bytes());
    format!("{}:{}", voter.public_key().to_hex(), hex::encode(signature.as_bytes()))
}

/// The vote lines `--signature` names: each argument is one line as `price sign` printed it, or a
/// file holding such lines (one vote per non-empty line) — so each validator can hand back a vote
/// file and the collector pass the files as they are.
fn vote_lines(args: &[String]) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for arg in args {
        match std::fs::read_to_string(arg) {
            Ok(text) => lines.extend(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from)),
            Err(_) => lines.push(arg.trim().to_string()),
        }
    }
    anyhow::ensure!(!lines.is_empty(), "no vote: pass at least one --signature line or vote file");
    Ok(lines)
}

/// The `SetRandPrice` action over `lines` (each a [`price_vote_line`]): every vote checked against
/// this chain's message for `(price, nonce)` before anything is sent — a vote for another genesis,
/// price or nonce is named here rather than refused by the node — each voter once, and the votes
/// in the ascending voter order the ledger requires. [`admit_action`]'s rules for the price vote.
fn price_action(genesis: &randprotocol_core::Hash, price: u64, nonce: u64, lines: &[String]) -> Result<randprotocol_core::Action> {
    let message = set_rand_price_message(genesis, price, nonce);
    let mut votes = Vec::with_capacity(lines.len());
    for line in lines {
        let (key, sig) = line.trim().split_once(':').context("a vote is `<voter public key hex>:<signature hex>`, as `price sign` prints it")?;
        let key = PublicKey::from_hex(key).map_err(|e| anyhow::anyhow!("a vote's voter key: {e}"))?;
        let sig = randprotocol_core::Signature::from_bytes(&hex::decode(sig).context("a vote's signature is not hex")?)
            .map_err(|e| anyhow::anyhow!("the vote by {}: {e}", key.address()))?;
        anyhow::ensure!(
            key.verify(message.as_bytes(), &sig),
            "the vote by {} is not a signature over this chain's price update to ${} at nonce {nonce} (another genesis hash, price or nonce?)",
            key.address(),
            format_usd_micros(price)
        );
        votes.push((key, sig));
    }
    votes.sort_by_key(|(key, _)| key.address());
    if let Some(w) = votes.windows(2).find(|w| w[0].0.address() == w[1].0.address()) {
        anyhow::bail!("validator {} votes twice; list each vote once", w[0].0.address());
    }
    Ok(randprotocol_core::Action::SetRandPrice { price_micros_per_rand: price, nonce, votes })
}

#[derive(Parser)]
#[command(name = "rand-node", version, about = "RAND full node: HotStuff BFT consensus, p2p discovery, shielded note ledger")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Audit v6, ZK-5a: run `init`, `run` or `verify` on a genesis whose `fri_profile` is `test`
    /// — 16 FRI queries and 4 grinding bits, about 17 bits of soundness, no protection against a
    /// forged proof. A release node refuses such a genesis without this (or
    /// `RAND_ALLOW_TEST_FRI_PROFILE=1`, for the test harnesses). Never on a chain with value.
    #[arg(long, global = true)]
    allow_test_fri_profile: bool,
}

/// Audit v6, ZK-5a: whoever writes or alters a genesis file can name the `test` FRI profile, and
/// a validator started from that file would run it — proving under 16 queries and 4 grinding
/// bits, ~17 bits, where a forgery is a few thousand attempts. The library (`node::start`, the
/// suites' path) is unchanged; the *binary* refuses the profile at `init`, `run` and `verify`
/// unless told, in so many words, that this is a test.
fn refuse_test_fri_profile(profile: &str, allowed: bool) -> Result<()> {
    if profile == "test" && !allowed {
        anyhow::bail!(
            "this genesis names fri_profile \"test\": 16 FRI queries and 4 grinding bits, about 17 bits of soundness — a \
             forged proof is a few thousand attempts, so it protects nothing. A release node refuses it; pass \
             --allow-test-fri-profile (or set RAND_ALLOW_TEST_FRI_PROFILE=1) only for a test harness"
        );
    }
    Ok(())
}

/// The flag, or the environment variable the test harnesses set.
fn test_fri_profile_allowed(cli: &Cli) -> bool {
    cli.allow_test_fri_profile || std::env::var("RAND_ALLOW_TEST_FRI_PROFILE").is_ok_and(|v| v == "1")
}

/// `rand-node pq-legacy-keys`'s text: one `role holder scheme` line per legacy key (`(pending)`
/// after a key in a rotation not yet in effect), then the policy line.
fn pq_legacy_keys_text(r: &randprotocol_core::pq_policy::LegacyKeyReport) -> String {
    let h = |x: Option<u64>| x.map_or_else(|| "unscheduled".to_string(), |h| h.to_string());
    // A key below level 3 prints as it always has; one that is level 3 but not the custody hybrid
    // (listed only once a custody-hybrid height is scheduled, issue #216) says so.
    let mut out: String = r
        .keys
        .iter()
        .map(|k| match k.needs.as_str() {
            "hybrid" => format!("{:?} {} {} (needs hybrid){}\n", k.role, k.holder, k.scheme, k.pending_marker()),
            _ => format!("{:?} {} {}{}\n", k.role, k.holder, k.scheme, k.pending_marker()),
        })
        .collect();
    let hybrid = match r.hybrid_height {
        Some(_) => format!(", custody-hybrid height {} ({})", h(r.hybrid_height), if r.hybrid_active { "in force" } else { "not in force" }),
        None => String::new(),
    };
    out += &format!(
        "{} legacy key(s) at height {}; agility height {}, level-3 height {} ({}){hybrid}; custody accounts: {}\n",
        r.keys.len(),
        r.height,
        h(r.agility_height),
        h(r.level3_height),
        if r.level3_active { "in force" } else { "not in force" },
        if r.custody_accounts.is_empty() { "none".to_string() } else { r.custody_accounts.join(", ") }
    );
    out
}

/// `--scheme`: a signature scheme's name (`dilithium2`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`,
/// `hybrid-ml-dsa-65-slh-dsa-128s`).
fn parse_scheme(s: &str) -> Result<randprotocol_core::crypto::SigScheme> {
    s.parse().map_err(|_| {
        anyhow::anyhow!("{s:?} is not a scheme: one of {}", randprotocol_core::crypto::SigScheme::ALL.map(|k| k.to_string()).join(", "))
    })
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new key file (refuses to overwrite an existing one). Dilithium2 unless
    /// `--scheme` names another (issue #214, `docs/pq-schemes.md`).
    Keygen {
        #[arg(long, default_value = "node.key.json")]
        out: PathBuf,
        /// The signature scheme: dilithium2 (the default, every chain today), ml-dsa-44,
        /// ml-dsa-65, ml-dsa-87 or hybrid-ml-dsa-65-slh-dsa-128s. A chain accepts an ML-DSA key
        /// only from its activation height (`pq_policy`); from the level-3 height a new
        /// validator, guardian, pause or custody signer key must be ml-dsa-65 or ml-dsa-87 (or
        /// the hybrid, for the custody roles); from the custody-hybrid height a new guardian,
        /// pause or custody signer key must be the hybrid, which is for those roles only. The
        /// default moves when activation is scheduled.
        #[arg(long, default_value = "dilithium2", value_parser = parse_scheme)]
        scheme: randprotocol_core::crypto::SigScheme,
    },
    /// Print the address, public key, and libp2p peer id of a key file.
    Address {
        #[arg(long)]
        key: PathBuf,
    },
    /// Write a genesis.json: every validator key is staked, and each `--alloc` becomes one
    /// shielded deposit note.
    Genesis {
        #[arg(long, default_value_t = 1)]
        chain_id: u64,
        /// A validator, as `<key file or hex public key>,<stake in RAND>,<payout rand1…>`;
        /// repeatable. The stake must be at least the staking minimum (1000 RAND) or the
        /// validator would be in the register but in no epoch's set. The payout address is where
        /// this validator's rewards and unbonded stake are paid, and it is part of the genesis
        /// hash: it is register state.
        #[arg(long = "validator", required = true, value_name = "KEY,STAKE,PAYOUT")]
        validators: Vec<String>,
        /// Blocks per epoch (spec §8): the validator set for epoch `e` is derived from the
        /// register as of the last block of epoch `e - 1`. Part of the genesis hash.
        #[arg(long, default_value_t = randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT)]
        epoch_blocks: u64,
        /// The largest program a `Deploy` may carry, in words (1..=65535, the zkVM's limit).
        /// Omitted, the file has no such field and the chain runs the 4 096-word default with a
        /// genesis hash byte-for-byte what it would have been before the flag existed; given,
        /// it is part of the genesis hash.
        #[arg(long)]
        max_program_words: Option<u32>,
        /// The largest proof a transaction may carry, in bytes (1048576..=33554432). Omitted,
        /// the file has no such field and the chain runs today's 2 MiB; given, it is part of the
        /// genesis hash.
        #[arg(long)]
        max_proof_bytes: Option<u32>,
        /// The largest block, and so the largest transaction, in bytes (4194304..=67108864, and
        /// at least 2 * the proof cap + 1 MiB,
        /// 3 * the proof cap + 1 MiB with --auth-guest, where a `Call` carries three proofs). Omitted, today's 4 MiB; given, it is part of the
        /// genesis hash.
        #[arg(long)]
        max_block_bytes: Option<u32>,
        /// The largest call input envelope, in bytes (18432..=1048576). Omitted, today's 18 432;
        /// given, it is part of the genesis hash.
        #[arg(long)]
        max_call_envelope_bytes: Option<u32>,
        /// The largest public input a `Deploy` may fix, in words (0..=65535). Omitted, 0 (no
        /// public input); given, it is part of the genesis hash.
        #[arg(long)]
        max_program_public_words: Option<u32>,
        /// Deposit notes `rand1<address>=<amount in RAND>`, repeatable. A redacted chain has
        /// no accounts, so there is no per-validator allocation: value only exists as a note
        /// someone holds the spend key for.
        #[arg(long = "alloc")]
        allocs: Vec<String>,
        #[arg(long, default_value = "genesis.json")]
        out: PathBuf,
        /// Testnet only: enable the faucet (`rand_mint`, up to 100 RAND per call).
        #[arg(long)]
        faucet: bool,
        /// Disable confidential computation (Deploy/Call transactions) on this chain.
        #[arg(long)]
        no_confidential: bool,
        /// zkVM FRI profile: production (default) or test (fast, insecure; tests only).
        #[arg(long, default_value = "production")]
        fri_profile: String,
        /// The aggregation section (chain 9), as
        /// `<bond RAND>,<max_covers>,<subsidy_base RAND>,<halving_blocks>,<window>`.
        /// Omitted entirely when absent, so an aggregation-less chain's file and hash are
        /// byte-for-byte today's.
        #[arg(long, value_name = "BOND,MAX_COVERS,SUBSIDY,HALVING,WINDOW")]
        aggregation: Option<String>,
        /// One admitted shape, as
        /// `<profile>,<tier>,<program>,<input>,<keccak>,<sha256>,<public>,<mem>,<hc hex>,<program digest hex>`;
        /// repeatable, required with `--aggregation`. The digest is 64 lowercase hex chars (the
        /// four words as 16 each); the activation placeholder must never ship — genesis
        /// validation refuses a zero digest.
        #[arg(long = "admitted-shape", value_name = "PROFILE,TIER,HEIGHTS…,HC,DIGEST")]
        admitted_shapes: Vec<String>,
        /// The RPL `tokens` section, as a `TokensConfig` JSON file (`{"registration_fee": …,
        /// "mint_cap_per_day": …, "tokens": [...]}`). Omitted entirely when absent, so a chain
        /// without one hashes byte-for-byte as before. A `bridge` section needs one, with a
        /// non-zero `mint_cap_per_day` (bridge hardening B1: per backing, per UTC day, in the
        /// token's eight-decimal units); a listed token needs a `bridge` section
        /// (`Genesis::build` validates both).
        #[arg(long, value_name = "TOKENS.JSON")]
        tokens: Option<PathBuf>,
        /// Audit v6 (TOK-1, issue #86): sets `"incremental_root": true` on the `--tokens`
        /// section — the registry's root becomes an incremental merkle commitment over
        /// `rand-token-leaf-2` leaves (`rand-token-registry-4`, the state root re-domained
        /// `rand-state-tokens-1`) and the node stores one row per token, rewriting only what a
        /// block changed. Part of the genesis hash (tagged `tokens_incremental_root`, after every
        /// tag before it); omitted, the section is the config file's and every chain through 20
        /// hashes as before. The file may carry the key itself; this is the same thing from the
        /// command line. Needs `--tokens`, refused by name without it.
        #[arg(long)]
        tokens_incremental_root: bool,
        /// Cut the genesis with incremental_nullifier_root: true (spec 2026-10-05 §4).
        #[arg(long)]
        incremental_nullifier_root: bool,
        /// The exact note-envelope size (spec 2026-09-26 §2.4): every note envelope — a bundle
        /// output, a faucet mint, a withdraw, a bridge deposit, a genesis alloc — must be exactly
        /// this many bytes, which lets every one of them carry a memo. Only `notes::
        /// MEMO_ENVELOPE_BYTES` (1860) is accepted today. Omitted entirely when absent, so a
        /// chain without the flag hashes byte-for-byte as before; given, it is part of the
        /// genesis hash and is set before this command's own `--alloc` notes are sealed, so they
        /// come out the declared length too.
        #[arg(long)]
        envelope_bytes: Option<u32>,
        /// Genesis vesting (`docs/vesting.md`): the timelocked allocations, as a `VestingConfig`
        /// JSON file (`{"entries": [{"id", "class", "beneficiary", "revoker"?, "amount",
        /// "start_ms", "cliff_ms", "linear_ms", "step_ms"?}]}`). Omitted entirely when absent.
        #[arg(long, value_name = "VESTING.JSON")]
        vesting: Option<PathBuf>,
        /// Multisig accounts (`docs/multisig.md`): the `multisig` section, as a `MultisigConfig`
        /// JSON file (`{"create_fee", "accounts": [{"salt", "signers", "threshold", "balance"}]}`),
        /// checked against `--chain-id`. Every seeded account's derived id is printed with its
        /// balance — the id the treasury's signers spend from. Omitted entirely when absent.
        #[arg(long, value_name = "MULTISIG.JSON")]
        multisig: Option<PathBuf>,
        /// Tree aggregation (`docs/aggregation.md` §3.8): the `aggregation_tree` section, as a
        /// `TreeConfig` JSON file (`shape`, `leaf_size`, `max_depth`, `leaf` heights, `vk_leaf`,
        /// `steps: [{heights, program_digest, key}]`, digests as four u64 limbs). Needs
        /// `--aggregation`. Checked before anything is written: the genesis bounds, then this
        /// build's rebuild of every pin (`agg_executor::check_tree_pins`, the node's startup
        /// check). Omitted entirely when absent.
        #[arg(long, value_name = "TREE.JSON")]
        aggregation_tree: Option<PathBuf>,
        /// The bundle guest the chain pins as `hc_bundle`: `v1` (the hidden-asset guest chains 14
        /// and 15 run) or `v2`, the branch-free guest whose instruction and lookup counts do not
        /// depend on which input slots are real or on the spent leaves' indices (INT-2 / GV-1).
        /// Both are the same statement and proof shape; this build verifies either. `v3` is the
        /// split-authorisation guest (delegated proving Phase 2): it takes the viewing key's `nk`
        /// and a salt instead of the spend key and publishes `c = H(AUTH, nk, salt)`, which a
        /// second, tiny auth proof over the spend key must match — so it needs `--auth-guest`.
        #[arg(long, value_name = "v1|v2|v3", default_value = "v1", value_parser = ["v1", "v2", "v3"])]
        bundle_guest: String,
        /// Pin this build's auth guest as the genesis `hc_auth` (split authorisation): every
        /// bundle then carries an auth proof over the spend key, bound to its transaction, whose
        /// output equals the bundle's `auth_commit`. Required with `--bundle-guest v3` and refused
        /// with `v1`/`v2` — the two come as a pair (only v3 publishes the commitment).
        #[arg(long)]
        auth_guest: bool,
        /// Pin this build's multisig auth guest as `hc_auth_multisig` (private multisig): an auth
        /// proof may then also be a `t`-of-`M` multisig's, verified against this guest. Requires
        /// `--auth-guest` (the multisig guest authorises bundle guest v3's spends too); at
        /// production FRI the chain needs `--max-proof-bytes` of at least 4 MiB.
        #[arg(long, requires = "auth_guest")]
        auth_multisig_guest: bool,
        /// Turn on the v0.6 rules as validity rules (`hardening_v6`): the pc window, uncallable
        /// deploys, canonical proof shapes and proof-of-work words, the call binding and the
        /// program-table floor. Absent, a node still refuses those at its pool, as policy.
        #[arg(long)]
        hardening_v6: bool,
        /// The gas section (design 2026-09-28 §4.2, §4.3, §7.1): units of RAND per gas. Given,
        /// the file gets a `gas` section (`metering: "circuit"`) and the price is part of the
        /// genesis hash; omitted, the file has none, byte-for-byte today's shape. The section is
        /// written only when this flag is given.
        #[arg(long)]
        gas_price: Option<u64>,
        /// The gas section's price per KiB (or part of one) of call proof and input envelope,
        /// from byte 0. Refused without `--gas-price`; defaults to
        /// [`randprotocol_core::gas::BYTE_PRICE_DEFAULT`] when that is given and this is not.
        #[arg(long)]
        byte_price: Option<u64>,
        /// The gas section's flat bundle gas limit (spec §4.3): every bundle proof's declared
        /// `GAS_LIMIT` must equal this exactly, and genesis accepts only `gas_max(14, 0, 0)` =
        /// `20 479` (today's tier-14 bundle guest), the default when `--gas-price` is given and
        /// this is not. Refused without `--gas-price`.
        #[arg(long)]
        bundle_gas_limit: Option<u64>,
        /// Phase 2 (spec §7.1): the dynamic price controller, as
        /// `<target_block_bytes>,<target_block_gas>,<adjust_bps>`. The floors (`min_gas_price`,
        /// `min_byte_price`) are set to the section's own starting prices. Refused without
        /// `--gas-price`; omitted, the prices this command writes never move.
        #[arg(long, value_name = "TARGET_BYTES,TARGET_GAS,ADJUST_BPS")]
        gas_dynamic: Option<String>,
        /// Audit v6, POOL-2: the ceiling the controller never lifts `gas_price` over (units);
        /// at least `--gas-price`. Refused without `--gas-dynamic`; omitted, no ceiling.
        #[arg(long)]
        max_gas_price: Option<u64>,
        /// The ceiling on `byte_price`, the same way; at least `--byte-price`.
        #[arg(long)]
        max_byte_price: Option<u64>,
        /// Audit v6, POOL-2: which bytes move `byte_price` — `paying` for a call's proof and
        /// input envelope only (a transfer, which pays no byte price, then moves none). Refused
        /// without `--gas-dynamic`; omitted, every transaction's bytes count (chain 18's rule).
        #[arg(long, value_name = "paying")]
        gas_byte_load: Option<String>,
        /// The `staking` section, as a `StakingConfig` JSON file (`{"faucet_budget_per_epoch": …,
        /// "bond_activation_epochs": …, …}`; `docs/staking.md` lists every field, audit v6's
        /// `admission_by_vote` among them). `Genesis::build` validates it. Omitted entirely when
        /// absent, so a chain without the flag hashes byte-for-byte as before — a cut script may
        /// still splice the section in by hand, as chains 15–18 were cut.
        #[arg(long, value_name = "STAKING.JSON")]
        staking: Option<PathBuf>,
        /// The consensus signing domain (audit v4): `1` binds every vote, new-view and proposal
        /// to this genesis. Omitted, the file has no such field (domain 0, chain 14's messages).
        #[arg(long, value_name = "0|1")]
        consensus_domain: Option<u32>,
        /// The testnet marker (audit v6, STAKE-2): the file says `"testnet": true`, which is
        /// what lets `--faucet` sit beside a `bridge` section spliced in later — a chain holding
        /// custody hands out no free RAND unless its genesis says it is a testnet. Part of the
        /// genesis hash when given; omitted, the file has no such field.
        #[arg(long)]
        testnet: bool,
        /// BIND-1 (audit v6): the top-level `binding_domain`. `1` binds the genesis hash into
        /// every transaction binding and every signed action message (a faucet mint, unbond,
        /// withdraw, the RPL token messages, the aggregator actions, the bridge governance
        /// messages), so a proof or a signature for this chain verifies on no other chain that
        /// shares its chain id; part of the genesis hash. Omitted, the file has no field —
        /// chains 14 to 19's rules, byte for byte — and **a wallet signs nothing for a chain id
        /// outside 14–19 without it**: every new chain from chain 20 is cut with `--binding-domain 1`.
        #[arg(long, value_name = "0|1")]
        binding_domain: Option<u32>,
        /// Issue #118: the top-level `proof_window_blocks`, 256..=4096 — how old, in blocks, a
        /// bundle's anchor and its `time` may be (one window for both). Omitted, the file has no
        /// field: 256 blocks, ~300 s at chain 18's 1.17 s blocks, which a delegated proof on a slow
        /// prover can miss. Part of the genesis hash when given; `docs/deploy.md` recommends 1024.
        #[arg(long, value_name = "BLOCKS")]
        proof_window_blocks: Option<u64>,
        /// RPL-2 (`docs/superpowers/specs/2026-09-30-rpl2-program-state-design.md`): the
        /// `program_state` section — program cells, program vaults and the `Invoke` action —
        /// with this cell fee in RAND units, added to an invoke's fee floor per cell it creates
        /// (at most 1 000 RAND). Given, the section is part of the genesis hash, bound last;
        /// omitted, the file has none and hashes byte-for-byte as before. It needs `--tokens`,
        /// `--gas-price`, `--hardening-v6` and `--auth-guest` (with `--bundle-guest v3`), each
        /// refused by name before any file is written.
        #[arg(long, value_name = "UNITS")]
        program_state_cell_fee: Option<u64>,
        /// PST-1: write `program_state.refuse_panics: true` — an `Invoke` whose call proof
        /// publishes the panic sentinel (`0xdeadbeef` in output 7) is refused by the chain. Bound
        /// into the genesis hash (last) only when given. Needs `--program-state-cell-fee`.
        #[arg(long)]
        program_state_refuse_panics: bool,
        /// Issue #168 (`docs/evm-block-context.md`): write
        /// `program_state.reference_block_window` — how many closed blocks an `InvokeAt` may
        /// name as its reference block, 256..=4096. Bound into the genesis hash (last) only when
        /// given. Needs `--program-state-cell-fee` and a chain that bounds its block time (a
        /// `bridge` or a `perps` section).
        #[arg(long, value_name = "BLOCKS")]
        program_state_reference_block_window: Option<u64>,
        /// The randomness beacon (`docs/evm-block-context.md` §11): one validator's hash-chain
        /// commitment, as `<validator address>=<64 hex>` (what `rand-node beacon init` prints);
        /// repeat for **every** `--validator`. Given, the file gets a `beacon` section, bound
        /// into the genesis hash (last); omitted, it has none and hashes byte for byte as
        /// before. Needs `--program-state-reference-block-window`.
        #[arg(long = "beacon-commitment", value_name = "ADDRESS=HEX")]
        beacon_commitments: Vec<String>,
        /// The beacon's `commit_delay_blocks`: how long a `BeaconCommit` waits before its
        /// commitment can be opened. Default 256 when `--beacon-commitment` is given.
        #[arg(long, value_name = "BLOCKS")]
        beacon_commit_delay_blocks: Option<u64>,
        /// Fee feedback (`docs/fees.md` §1.3): the `fees` section, as a `FeesConfig` JSON file
        /// (`{"burn_base": true, "subsidy_net_of_fees": true, "burn_floor": true,
        /// "proposer_share_bps": 4000, "prove_base": 600000}`, each optional).
        /// `Genesis::build` validates it — `burn_floor` needs `burn_base`; `subsidy_net_of_fees`,
        /// `proposer_share_bps` (at most 10000) and `prove_base` need an aggregation section. Omitted entirely when absent; a section with no `true`
        /// flag contributes nothing to the genesis hash either.
        #[arg(long, value_name = "FEES.JSON")]
        fees: Option<PathBuf>,
        /// RPL-3: the `perps` section — perpetual futures, proved off chain by the engine guest —
        /// as a `PerpsConfig` JSON file (`{"collateral_asset", "max_tier", "max_window_blocks",
        /// "max_block_inputs", "min_deposit" (optional, 0), "engine_hc", "genesis_root",
        /// "markets": [...]}`, the two commitments as 64 hex
        /// characters). Given, the section is part of the genesis hash; omitted, the file has
        /// none and hashes byte-for-byte as before. It needs `--tokens`, `--gas-price`,
        /// `--hardening-v6` and `--auth-guest` (with `--bundle-guest v3`), each refused by name
        /// before any file is written; the section's own bounds are the build's to refuse.
        #[arg(long, value_name = "PERPS.JSON")]
        perps: Option<PathBuf>,
    },
    /// Print one genesis alloc note as JSON — the object that goes into a genesis file's `alloc`
    /// list — sealed to `--to` exactly as `genesis --alloc` seals one, so the owner's wallet finds
    /// it on its first scan. With `--asset <index>` it is a note of the bridged token the genesis
    /// lists at that index (the first listed token is 1): its opening carries the `asset`, and the
    /// genesis must give that token's backings `locked` amounts summing to exactly its notes
    /// (chain 15's genesis custody). A bridged genesis cannot be written by `genesis` itself —
    /// its `bridge` section is spliced in afterwards — so a token note is spliced in the same way.
    AllocNote {
        /// The owner, a `rand1…` shielded address.
        #[arg(long)]
        to: String,
        /// The amount in whole units, scaled by the asset's own decimals: nine for RAND at asset 0
        /// (`10` is 10 RAND), eight for a bridged token (`10` at asset 1 is 10 zUSD = 10^9 units).
        #[arg(long)]
        amount: String,
        /// The note's asset: 0 (RAND, the default) or a listed token's registry index.
        #[arg(long, default_value_t = 0)]
        asset: u32,
        /// The genesis's `envelope_bytes` (spec 2026-09-26 §2.4), when it sets one: the note is
        /// sealed in that envelope format, as `genesis --envelope-bytes` seals its own `--alloc`
        /// notes. Omitted, the legacy format — a genesis carrying `envelope_bytes` refuses such a
        /// note (`AllocEnvelopeSize`).
        #[arg(long)]
        envelope_bytes: Option<u32>,
    },
    /// Initialise a data directory from a genesis file.
    Init {
        #[arg(long)]
        datadir: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
    },
    /// Run the node.
    Run {
        #[arg(long)]
        datadir: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "/ip4/0.0.0.0/tcp/30303")]
        listen: Vec<Multiaddr>,
        /// Bootstrap peer multiaddr (with /p2p/<peer-id>), repeatable. Its peer id is reserved:
        /// admitted past the inbound connection cap.
        #[arg(long)]
        bootstrap: Vec<Multiaddr>,
        /// A peer id admitted past the inbound connection cap and served from the validators'
        /// share of the sync budget (audit v6, NET-1), repeatable. Validators' ids are learned
        /// from their signed bindings and remembered across restarts; list them here for a freshly
        /// cut chain, whose store has none yet.
        #[arg(long = "reserved-peer", value_name = "PEER_ID")]
        reserved_peer: Vec<libp2p::PeerId>,
        /// Accept only gossip that carries a valid author signature, sequence number and source
        /// (gossipsub's strict validation; audit v6, CH-7). Every node signs what it publishes,
        /// so this drops only forged unsigned messages, and a strict node and a permissive one
        /// exchange honest gossip both ways.
        #[arg(long)]
        strict_gossip: bool,
        /// Gossip transactions only on the anonymous lane `rand/{chain}/tx/2` (issue #146): stop
        /// subscribing to and relaying on the legacy signed topic `rand/{chain}/tx` as well.
        /// Since audit v12 (PRIV-601) a node never publishes its own transactions there unless
        /// `--legacy-tx-publish`; this flag also stops it hearing and relaying older nodes' copies.
        /// The default from v0.9.0 on (`--legacy-tx-relay` keeps the topic there).
        #[arg(long)]
        anonymous_tx_only: bool,
        /// Keep subscribing to and relaying on the legacy signed topic `rand/{chain}/tx` on a
        /// release that leaves it by default (v0.9.0 on), for a chain that still runs nodes from
        /// before v0.8.3. No effect before v0.9.0, where the topic is kept anyway, nor under
        /// `--anonymous-tx-only`. This node's own transactions still go on the anonymous lane only
        /// unless `--legacy-tx-publish`.
        #[arg(long)]
        legacy_tx_relay: bool,
        /// Also publish this node's transactions, signed, on the legacy topic `rand/{chain}/tx`
        /// (audit v12, PRIV-601). Each copy there names this node as its publisher, which is what
        /// the anonymous lane and the stem exist to hide, so it is off by default. Only for a
        /// chain that still runs nodes from before v0.8.3 that must hear this node's transactions
        /// over gossip (they still get them in blocks without it). Ignored under
        /// `--anonymous-tx-only`.
        #[arg(long)]
        legacy_tx_publish: bool,
        /// Dandelion++ stem relay for transactions (issue #145): a transaction this node's RPC
        /// accepts, or a peer stems to it, goes to one stem successor over a direct send instead of
        /// being broadcast, and is fluffed onto gossip a few hops later, so the first node to
        /// publish it is not the one it was submitted to. Only peers that advertise the stem
        /// protocol (v0.8.3 and later) are ever sent a stem; with none, a transaction is published
        /// at once, as before. `off`: no stem sent or accepted.
        #[arg(long, value_name = "on|off", default_value = "on", value_parser = ["on", "off"])]
        dandelion: String,
        /// q: the probability that a stem relay fluffs (publishes on gossip) instead of passing
        /// the transaction on. Expected stem length is 1/q relays.
        #[arg(long, value_name = "Q", default_value_t = randprotocol_node::dandelion::DEFAULT_FLUFF_PROB, value_parser = parse_fluff_prob)]
        dandelion_fluff_prob: f64,
        /// The stem embargo's fixed part, b, in milliseconds: a node holding a stem transaction,
        /// the submitting node included, fluffs it itself if it has not seen it on gossip after
        /// b + min(Exp(mean b/4), b). The fail-safe against a successor that drops it. Below
        /// 3000 ms (twice the 1.5 s stem acknowledgement timeout) a successor that never answers
        /// may not be rerouted around before the embargo fires.
        #[arg(long, value_name = "MS", default_value_t = randprotocol_node::dandelion::DEFAULT_EMBARGO.as_millis() as u64, value_parser = clap::value_parser!(u64).range(100..=600_000))]
        dandelion_embargo_ms: u64,
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: SocketAddr,
        /// Take part in consensus with this node's key. A key in no current epoch's validator
        /// set observes until an epoch admits it (spec §8), so a validator that bonds in after
        /// genesis does not need a restart.
        #[arg(long)]
        validator: bool,
        /// Disable LAN discovery via mDNS.
        #[arg(long)]
        no_mdns: bool,
        #[arg(long, default_value_t = 1000)]
        block_interval_ms: u64,
        #[arg(long, default_value_t = 3000)]
        view_timeout_ms: u64,
        /// Startup chain integrity check: off, quick (skipped when this same clean build already verified the store through its head; otherwise structure + ledger replay), replay (quick, never skipped), full (replay plus every QC's votes).
        #[arg(long, default_value = "quick")]
        verify_chain: String,
        /// Keep the raw proofs of sealed bundles (block aggregation, spec §6.2): an archive
        /// node. By default the pruning pass rewrites a sealed bundle's record to its pruned
        /// form (`pv::NUM` = 35 public values + the declared shape) once the window passes.
        #[arg(long)]
        keep_raw_proofs: bool,
        /// Let the viewing-key methods answer callers that are not on loopback.
        ///
        /// Off by default (audit v3, VK-3): nothing in the RPC authenticates anyone, and the
        /// facility exists for this node's own explorer. Open it only behind something that does
        /// authenticate — otherwise a stranger can fill every viewing-key slot and keep scans
        /// running against this node.
        #[arg(long)]
        rpc_viewing_open: bool,
        /// A second, public JSON-RPC listener (audit v6, VK-2 / RPC-4): point a reverse proxy or
        /// an SSH forward at this, never at `--rpc`. It answers a fixed set of read methods and
        /// `rand_sendTransaction` — no viewing-key methods, no `rand_mint`, no `rand_getPeers` —
        /// takes no batch and no WebSocket, and meters every caller together (behind a proxy
        /// they all arrive from one address, and that address is loopback, which `--rpc` trusts).
        /// Also read from `RAND_NODE_PUBLIC_RPC`, so a systemd drop-in can turn it on without
        /// rewriting `ExecStart` (`deploy/systemd/rand-node.service.d/60-public-rpc.conf`).
        #[arg(long, env = "RAND_NODE_PUBLIC_RPC")]
        public_rpc: Option<SocketAddr>,
        /// Require a bearer token on the viewing-key methods of `--rpc`: the first line of this
        /// file, at least 32 characters, sent by the explorer as `Authorization: Bearer <token>`.
        /// With it, being on loopback is no longer enough (every process on the host is), and a
        /// caller anywhere that presents it is served. A file, so the token is not in `ps`.
        #[arg(long)]
        rpc_viewing_token_file: Option<PathBuf>,
        /// Refuse to start with less than this many MB free on the data directory's filesystem,
        /// and report `disk_low` in `rand_getHealth` under four times it (audit v4 OPS-3). Zero
        /// disables the guard.
        #[arg(long, default_value_t = 1024)]
        min_free_disk_mb: u64,
        /// Keep only this much block history (history pruning spec §1): `<n>m`, `<n>h` or
        /// `<n>d`, at least `1h`. Blocks whose timestamp is older than the head's minus this
        /// window lose their block, QC, transactions and receipts; the ledger stays. Never set
        /// on a mainnet node or on the testnet's archive.
        #[arg(long, value_parser = parse_prune_history)]
        prune_history: Option<Duration>,
        /// Host the delegated prover (`prover_*` JSON-RPC) on this address: its own listener,
        /// never a method of the public RPC, so it must differ from `--rpc`. The node refuses to
        /// start without `<prover-home>/prover.key.json` (make it with `rand-prover keygen`).
        #[arg(long)]
        prover: Option<SocketAddr>,
        /// Directory holding the prover's prover.key.json and pairings.json [default: <datadir>/prover].
        #[arg(long)]
        prover_home: Option<PathBuf>,
        /// Retired (VK-4): still parsed, so a unit file that passes it fails with the reason
        /// instead of an "unexpected argument"; `run` refuses to start when it is given.
        #[arg(long, hide = true)]
        prover_accept_spend_key: bool,
        /// Proofs the hosted prover runs at once.
        #[arg(long, default_value_t = 1)]
        prover_max_parallel: usize,
        /// Jobs the hosted prover queues beyond those running.
        #[arg(long, default_value_t = 8)]
        prover_max_queue: usize,
        /// Prove on the CUDA backend (a build with the `cuda` feature); no CPU fallback. With
        /// neither this nor `--prover-cpu`, a CUDA build takes a visible GPU and logs that it did.
        #[arg(long)]
        prover_cuda: bool,
        /// Prove on the CPU even when a GPU is visible to a CUDA build.
        #[arg(long, conflicts_with = "prover_cuda")]
        prover_cpu: bool,
        /// CPU threads the hosted prover's proofs use (default: the cores minus one, at most 8 —
        /// `docs/node-hardware.md` §6; `RAYON_NUM_THREADS` when set).
        #[arg(long, value_name = "N")]
        prover_threads: Option<usize>,
        /// Proof-verification workers (default: the cores minus two, at least four — spec 2026-10-05 §6).
        #[arg(long, value_name = "N")]
        verify_workers: Option<usize>,
        /// The highest perps state-proof tier this node verifies for its pool when it holds no
        /// verifier key for the proof's shape (CON-601): a key build at tier 18 peaks at ~4 GB
        /// and at 20 ~16 GB, so a cold proof above this is refused before any work — not
        /// verified, pooled, relayed or proposed here. Node policy only: a block carrying such a
        /// proof still applies (and builds its key). One of 10, 12, 14, 16, 18, 20. Default: the
        /// highest tier whose build fits in three quarters of the memory left — the host's RAM or
        /// its cgroup's `memory.high`/`memory.max` if lower, less the node's resident size,
        /// re-measured every minute and held at 16 or lower for the first minute after a start
        /// (CON-701; 16 from ~1.43 GB left, 18 from ~5.73 GB, 20 from ~22.9 GB).
        #[arg(long, value_name = "TIER", value_parser = parse_state_proof_tier)]
        max_state_proof_tier: Option<u8>,
        /// MSA-4: stop pooling `CreateMultisig` once the chain's multisig register holds this
        /// many accounts (the genesis-seeded ones included): such a create is not verified,
        /// pooled, relayed or proposed here. Node policy only, for a chain whose genesis sets no
        /// `multisig.max_accounts` (chain 21): a block carrying a create still applies, so the
        /// cap holds only as far as the proposers run it. Default: no cap.
        #[arg(long, value_name = "COUNT")]
        max_multisig_accounts: Option<u64>,
        /// Admission memory budget in MiB (issue #157): one byte budget over RPC request bodies
        /// and transactions waiting for verification, gossiped or submitted. Past it,
        /// `rand_sendTransaction` answers -32005 (busy, retry) and gossiped transactions are shed
        /// unpenalised. Default: 1/16 of the host's RAM within 64–256 MiB, and never under one
        /// largest transaction (body cap plus block cap); a value under that is refused.
        #[arg(long, value_name = "MIB", value_parser = clap::value_parser!(u64).range(1..))]
        admission_budget_mb: Option<u64>,
        /// Refuse `rand_getScanLeaves` on both listeners (audit v12, RPC-201). A wallet before
        /// v0.8.3 scans with it and then fetches only its own leaves, which tells this node which
        /// leaves it owns; `rand` v0.8.3+ never calls it. Served by default before v0.9.0 and
        /// refused by default from v0.9.0 on (`--enable-scan-leaves` serves it there).
        #[arg(long, conflicts_with = "enable_scan_leaves")]
        disable_scan_leaves: bool,
        /// Serve `rand_getScanLeaves` on a release that refuses it by default (v0.9.0 on), for an
        /// operator who still has wallets before v0.8.3 to serve and accepts that the node learns
        /// which leaves they own (RPC-201). No effect before v0.9.0, where it is served anyway.
        #[arg(long)]
        enable_scan_leaves: bool,
        /// Apply incoming proposals on the consensus loop, as before v0.8.0, instead of on a
        /// blocking worker (spec 2026-10-11 off-loop apply §4.5): the kill switch. The by-hash
        /// fetch answer binding is a separate fix and stays on.
        #[arg(long)]
        apply_proposals_inline: bool,
        /// Skip the free-memory gate that refuses a prover the machine cannot hold.
        #[arg(long)]
        prover_skip_memory_check: bool,
        /// A web origin whose pages may read the hosted prover's replies (repeatable). Given at
        /// least once, the values are the whole list; absent, browser extensions and loopback
        /// pages only (`docs/prover.md` §6.1). `*` allows every website.
        #[arg(long = "prover-allow-origin", value_name = "ORIGIN")]
        prover_allow_origin: Vec<String>,
        /// The fee every job sent to the hosted prover must pay, in RAND (display units, up to
        /// 9 decimals): one RAND output to --prover-fee-address inside the bundle proved.
        #[arg(long, value_name = "RAND", requires = "prover_fee_address")]
        prover_fee: Option<String>,
        /// The shielded address (`rand1…`) the hosted prover's fee is paid to.
        #[arg(long, value_name = "ADDRESS", requires = "prover_fee")]
        prover_fee_address: Option<String>,
        /// Units (10⁻⁹ RAND) per gas the pool demands of a call, over `gas_max` of its proof
        /// header (spec 2026-09-28 §4.1). Admission policy, not a chain rule. `0` with
        /// `--byte-price 0` runs no policy: the ledger's tier schedule alone.
        #[arg(long, default_value_t = randprotocol_core::gas::GAS_PRICE_DEFAULT)]
        gas_price: u64,
        /// Units per KiB (or part) of a call's proof and input envelope, from byte 0.
        #[arg(long, default_value_t = randprotocol_core::gas::BYTE_PRICE_DEFAULT)]
        byte_price: u64,
        /// The precomputed msauth verifier key file (private multisig, read only on a chain
        /// naming `hc_auth_multisig`). Default: `$RAND_MSAUTH_VK`, else
        /// `msauth-vk-<profile>.bin` beside this binary (`/usr/local/bin/msauth-vk-production.bin`
        /// on the fleet). A missing or unpinned file refuses the start.
        #[arg(long, value_name = "PATH")]
        msauth_vk: Option<PathBuf>,
        /// Development only: when the msauth key file is missing, build the key on this host
        /// (~80 s, ~4 GB at production) instead of refusing to start. Never set by a deploy script.
        #[arg(long)]
        build_msauth_key: bool,
        /// CON-601: the directory holding the pinned perps state-proof key files (read only on a
        /// chain whose genesis lists `perps.state_proof_keys`). Default: `$RAND_PERPS_KEY_DIR`,
        /// else this binary's own directory (`/usr/local/bin` on the fleet). A missing or unpinned
        /// file refuses the start; a pinned key is never built.
        #[arg(long, value_name = "DIR")]
        perps_key_dir: Option<PathBuf>,
    },
    /// Verify the chain in a data directory without running the node.
    Verify {
        #[arg(long)]
        datadir: PathBuf,
        /// off, quick, replay or full, as for `run --verify-chain` (`replay` is the same as `quick`
        /// here: this command always walks).
        #[arg(long, default_value = "full")]
        mode: String,
        /// Truncate the damaged tail (safety state is kept). Without this, only report.
        #[arg(long)]
        repair: bool,
        /// The precomputed msauth verifier key file, as for `run` (read only on a chain naming
        /// `hc_auth_multisig`; a missing or unpinned file refuses the verify — it never builds).
        #[arg(long, value_name = "PATH")]
        msauth_vk: Option<PathBuf>,
        /// CON-601: the pinned perps state-proof key files' directory, as for `run`.
        #[arg(long, value_name = "DIR")]
        perps_key_dir: Option<PathBuf>,
    },
    /// Database maintenance on a stopped node's data directory.
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// A stopped validator's consensus safety state: read it, clear a recorded safety halt, or
    /// release a lock on a block that is lost for good. Every one of these opens the data
    /// directory itself, so none runs beside a live node.
    Safety {
        #[command(subcommand)]
        cmd: SafetyCmd,
    },
    /// Show node status.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Level 3 (issue #214, `docs/pq-schemes.md`): the keys still holding a validator, PQ guardian,
    /// pause-key or custody-signer role with a scheme below ML-DSA-65 (`rand_getPqLegacyKeys`).
    /// One line per key, then the policy's heights; `--json` prints the report as the node serves
    /// it.
    PqLegacyKeys {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        json: bool,
    },
    /// Print this node's `Registration` (hex) for a wallet to attach to the bond that registers
    /// it. The bond itself is a wallet transaction: it burns the stake out of the wallet's own
    /// notes, which a node has none of.
    Register {
        #[arg(long)]
        key: PathBuf,
        /// Where this validator's rewards and unbonded stake are paid (`rand1…`).
        #[arg(long)]
        payout: String,
        /// The chain to register on is read from here: a registration is signed over the chain
        /// id, so one written for the wrong chain is simply refused.
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Sign the v2 registration (`rand-register-2`: the chain's genesis hash, read from
        /// `--rpc`, and the validator's address beside the chain id and payout). Required on a
        /// chain whose genesis sets `staking.registration_v2`; a v1 registration is refused
        /// there, and a v2 one everywhere else.
        #[arg(long)]
        v2: bool,
    },
    /// Move bonded stake into unbonding. Withdrawable two epochs later; free.
    Unbond {
        /// Amount in RAND.
        amount: String,
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Pay released stake and rewards into a note at this validator's payout address, less the
    /// bundle base the withdraw pays the block's proposer.
    Withdraw {
        /// Amount in RAND.
        amount: String,
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Admission by vote (audit v6, STAKE-2; `docs/staking.md`): on a chain whose genesis sets
    /// `staking.admission_by_vote`, a new validator key registers only once validators holding
    /// more than two thirds of the voting weight have signed it in. `sign` is each validator's
    /// half (offline: a key file and the genesis hash); `submit` assembles the votes and sends the
    /// fee-less `AdmitValidator`.
    Admit {
        #[command(subcommand)]
        cmd: AdmitCmd,
    },
    /// The validator set's RAND/USD price (genesis `fees.usd_subsidy`, `docs/fees.md` §1.3): the
    /// price the dollar-indexed sealing subsidy converts at, set by vote, not by an oracle.
    /// `status` reads it; `sign` is each validator's vote (offline); `submit` assembles the votes
    /// and sends the fee-less `SetRandPrice` — `admit`'s shape for the price.
    Price {
        #[command(subcommand)]
        cmd: PriceCmd,
    },
    /// The randomness beacon (genesis `beacon`, `docs/evm-block-context.md` §11): this
    /// validator's seed file and its commitment on the chain. `init` makes the seed and prints
    /// the commitment a genesis lists; `commitment` prints it again; `recommit` registers a new
    /// one on a running chain (a spent chain, a lost seed, a validator that joined after
    /// genesis); `status` says whether the seed file opens what the chain holds and how many
    /// reveals are left.
    Beacon {
        #[command(subcommand)]
        cmd: BeaconCmd,
    },
    /// Genesis vesting (`docs/vesting.md`): a timelocked allocation's holder and revoker side —
    /// status, claim, revoke, and bonding locked RAND. The key is made with `keygen` and its
    /// public key read with `address`; `--key` below is the entry's beneficiary (or revoker) key.
    Vesting {
        #[command(subcommand)]
        cmd: VestingCmd,
    },
    /// Multisig accounts (`docs/multisig.md`): derive an id offline, read an account, and the
    /// signers' side of a payment out of it and of a signer-set rotation — each three steps
    /// (`prepare` → `sign` per signer → `submit`), like `vesting revoke`. Creating and funding an
    /// account need a shielded spend, so they are the wallet's (`rand multisig create|deposit`).
    Multisig {
        #[command(subcommand)]
        cmd: MultisigCmd,
    },
    /// Audit v6, BRG-14: sign and submit the bridge's post-quantum rotations (`docs/bridge.md`
    /// §21.1, §21.5) — the PQ guardian set, the pause key, and a cancel of a pending rotation.
    /// Each is `message` (print what will be signed, for every signer to compare), `sign` (one
    /// key file → one `index:signature` line) and `submit` (assemble the collected lines).
    BridgeGov {
        #[command(subcommand)]
        cmd: BridgeGovCmd,
    },
    /// The aggregator role on a chain with an `aggregation` section (block aggregation,
    /// spec §2.2): register, unbond, withdraw. The register's twins, one register over.
    Aggregator {
        #[command(subcommand)]
        cmd: AggregatorCmd,
    },
    /// The aggregate daemon (spec §8): poll the unsealed work list, fetch the raw bundles,
    /// prove one aggregate over them, and submit it — a separate process from the validator,
    /// needing only an RPC endpoint and the registered key.
    Aggregate {
        /// The aggregator key file: the key the register knows, and the key that signs.
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Keep polling instead of submitting once and exiting.
        #[arg(long)]
        watch: bool,
        /// Seconds between polls in `--watch` mode.
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
        /// Return once the node accepts the aggregate instead of waiting for it to commit.
        #[arg(long)]
        no_wait: bool,
        /// In `--watch` mode, exit non-zero after this many consecutive failed passes (a failed
        /// pass is otherwise logged and retried on the interval). The default, 20 consecutive
        /// failed passes, is at least five minutes at the default interval (a hanging node also
        /// costs the read timeout per call).
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
        watch_max_failures: u32,
        /// `flat` (one aggregate over up to `max_covers` bundles) or `tree` (tree aggregation,
        /// `docs/aggregation.md` §3.8: `L·2^d` bundles proved as `rv32n` leaves and 2-to-1 steps,
        /// on a chain whose genesis has an `aggregation_tree` section).
        #[arg(long, default_value = "flat", value_parser = parse_layout)]
        layout: randprotocol_core::types::AggregateLayout,
    },
    /// The precomputed msauth verifier key (private multisig, plan Task 2b). `--profile P --out
    /// FILE` builds the key (a big host: ~80 s, ~4 GB at production) and writes the blob, printing
    /// `sha256 <hex>  bytes <n>`; `--check FILE` prints a file's SHA-256; `--print-pinned P` prints
    /// this build's pin. A validator loads the blob from beside its binary
    /// (`/usr/local/bin/msauth-vk-production.bin`) and never builds it.
    KeygenMsauthVk {
        #[arg(long, requires = "out")]
        profile: Option<String>,
        #[arg(long, requires = "profile")]
        out: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["profile", "out", "print_pinned"])]
        check: Option<PathBuf>,
        #[arg(long, value_name = "PROFILE", conflicts_with_all = ["profile", "out"])]
        print_pinned: Option<String>,
    },
    /// CON-601: the pinned perps state-proof verifier keys. `--profile P --out-dir DIR` builds
    /// each canonical shape's key for `--max-tier` / `--engine-program-log-height` /
    /// `--max-window-blocks` (chain 22's 18 / 14 / 64 by default; a big host: ~3.3–4 GB a tier-18
    /// key) and writes `DIR/perp-vk-<profile>-t…-p2h….bin`, printing `<file> sha256 <hex> bytes
    /// <n>` per key; `--check FILE` prints a file's SHA-256; `--print-pinned P` prints this build's
    /// chain-22 files and digests; `--genesis-json DIR` prints the `perps.state_proof_keys` list
    /// for the files in DIR. A validator loads the files from beside its binary and never builds.
    KeygenPerpVk {
        #[arg(long, requires = "out_dir")]
        profile: Option<String>,
        #[arg(long, requires = "profile")]
        out_dir: Option<PathBuf>,
        #[arg(long, default_value_t = randprotocol_zkvm::executor::perp_vk::CHAIN22_MAX_TIER)]
        max_tier: u8,
        #[arg(long, default_value_t = randprotocol_zkvm::executor::perp_vk::CHAIN22_ENGINE_PROGRAM_LOG_HEIGHT)]
        engine_program_log_height: u8,
        #[arg(long, default_value_t = randprotocol_zkvm::executor::perp_vk::CHAIN22_MAX_WINDOW_BLOCKS)]
        max_window_blocks: u64,
        /// Only the shape with this public height (with `--out-dir`; one key per run).
        #[arg(long)]
        public_log_height: Option<u8>,
        #[arg(long, conflicts_with_all = ["profile", "out_dir", "print_pinned", "genesis_json"])]
        check: Option<PathBuf>,
        #[arg(long, value_name = "PROFILE", conflicts_with_all = ["profile", "out_dir", "genesis_json"])]
        print_pinned: Option<String>,
        #[arg(long, value_name = "DIR", conflicts_with_all = ["profile", "out_dir"])]
        genesis_json: Option<PathBuf>,
    },
    /// Benchmarks of the node's own paths; no network, no database.
    Bench {
        #[command(subcommand)]
        cmd: BenchCmd,
    },
}

#[derive(Subcommand)]
enum BenchCmd {
    /// The validator hot path at synthetic load: one validator on the StubExecutor, `--bundles`
    /// bundles a block (four nullifier and four commitment slots each: two real, two dummy) for `--blocks` blocks through the
    /// real HotStuff propose/apply/commit path. Prints one timing row every `--report-every`
    /// blocks and exits non-zero if the last block's apply time is over `--fail-over-ms`
    /// (`docs/compute-optimization.md` §3.6).
    Apply {
        #[arg(long, default_value_t = randprotocol_core::gas::MAX_BLOCK_TXS)]
        bundles: usize,
        #[arg(long, default_value_t = 10_000)]
        blocks: u64,
        #[arg(long, default_value_t = 500)]
        report_every: u64,
        /// Cut the harness genesis with `incremental_nullifier_root: true`.
        #[arg(long)]
        incremental_nullifier_root: bool,
        #[arg(long, default_value_t = 300)]
        fail_over_ms: u64,
    },
    /// Signature schemes side by side (issues #214, #216, `docs/pq-schemes.md`): per-signature
    /// sign and verify time (median, one thread), one vote's and a `--validators`-vote QC's
    /// encoded size, that QC's verify time on consensus's parallel path (none for the custody
    /// hybrid, which no validator may hold), and six bridge guardians' co-signatures' encoded size
    /// and verify time; plus the hybrid's SLH-DSA half alone and a verdict-memo hit. Build with
    /// `--release`.
    Sig {
        #[arg(long, default_value_t = 500)]
        iters: usize,
        #[arg(long, default_value_t = 100)]
        validators: usize,
        #[arg(long, default_value_t = 20)]
        qc_rounds: usize,
    },
}

/// `rand-node db …`: offline maintenance, run with the node stopped (RocksDB's lock refuses a
/// second opener).
#[derive(Subcommand)]
enum DbCmd {
    /// Before rolling back to a pre-v0.3 build: drop the `receipts_by_program` column family and
    /// its built marker. The old build lists fifteen families and RocksDB refuses to open a
    /// database with a sixteenth, so without this the downgraded node never starts. A later
    /// v0.3 start rebuilds the index from the receipts.
    DropReceiptsIndex {
        #[arg(long)]
        datadir: PathBuf,
    },
    /// Before rolling back to a build from before RPL-3 (v0.7.1 or earlier): drop the
    /// `perp_inputs` column family, which this build creates on every database at first open.
    /// The old build lists seventeen families and RocksDB refuses to open a database with an
    /// eighteenth. Refused, untouched, on a perps chain's database (no older build can follow
    /// that chain) or when the family holds rows.
    DropPerpInputs {
        #[arg(long)]
        datadir: PathBuf,
    },
    /// Before rolling back to v0.8.0 (audit v10, MSA-4): write the multisig register's rows back
    /// as v0.8.0's one blob and drop the `multisig_accounts` column family, which this build
    /// creates on every database and v0.8.0 cannot open. Refused, untouched, when the register is
    /// capped by genesis `multisig.max_accounts` (no older build can follow that chain).
    RestoreMultisigBlob {
        #[arg(long)]
        datadir: PathBuf,
    },
}

/// `rand-node safety …` (audit v6, CON-4 and CON-5).
#[derive(Subcommand)]
enum SafetyCmd {
    /// Print the view, the last voted view, the high QC, the lock and any recorded safety halt.
    Status {
        #[arg(long)]
        datadir: PathBuf,
    },
    /// Clear a recorded safety halt so the node may start again. The node stopped because a
    /// certified three-chain tried to commit a block that does not descend from its committed
    /// head: read `safety status`, compare this node's head with the fleet's, and re-sync from
    /// an archive if it differs, before clearing anything.
    ClearHalt {
        #[arg(long)]
        datadir: PathBuf,
        /// Required: this is the acknowledgement that the halt was read and acted on.
        #[arg(long)]
        i_have_compared_this_node_with_the_fleet: bool,
    },
    /// Lower the persisted lock to the committed head's certificate. The lock is this
    /// validator's promise not to vote for a branch that does not extend the locked block;
    /// releasing it gives that promise up. For a validator whose locked block is lost for good
    /// (no peer serves it, no proposal outranks the lock) — never to hurry one along.
    ReleaseLock {
        #[arg(long)]
        datadir: PathBuf,
        /// Required: this is the acknowledgement of what is given up.
        #[arg(long)]
        i_give_up_this_validators_lock: bool,
    },
}

/// `rand-node aggregator …`: the register actions.
#[derive(Subcommand)]
enum AggregatorCmd {
    /// Print a signed registration for this key and payout (`--bond` is the genesis bond you
    /// *intend* to burn through the wallet's `submit`; the chain's config rules the value).
    Register {
        #[arg(long)]
        key: PathBuf,
        /// The bond you will burn at registration, in RAND — a note to yourself: the
        /// registration's signature does not carry it, the genesis config decides it.
        #[arg(long)]
        bond: String,
        /// Where this aggregator's payments are paid (`rand1…`).
        #[arg(long)]
        payout: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Stop this aggregator submitting; the bond releases after the chain's window.
    Unbond {
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Pay the released bond into a note at the payout address, less the bundle base.
    Withdraw {
        #[command(flatten)]
        staking: StakingArgs,
    },
}

/// What `unbond` and `withdraw` both need.
///
/// Both are signed by the *node's* key and ride without a bundle, like a faucet mint: a validator
/// key owns no notes, so there is nothing to pay a fee from and nothing to prove. An unbond is
/// free; a withdraw pays the bundle base out of the amount it withdraws, to the proposer of the
/// block that applies it. So neither command takes a wallet, and both return in a block's time
/// rather than a proof's.
/// `rand-node bridge-gov …` (audit v6, BRG-14).
#[derive(Subcommand)]
enum BridgeGovCmd {
    /// Replace the whole PQ guardian set (`RotatePqGuardians`, or `…V2` with possession).
    RotatePq {
        #[command(subcommand)]
        step: RotateStep,
    },
    /// Replace the pause key (`RotatePauseKey`, or `…V2` with possession).
    RotatePause {
        #[command(subcommand)]
        step: RotateStep,
    },
    /// Drop a pending rotation before it takes effect (`CancelRotation`), signed by the current
    /// pause key; only on a chain with `bridge.rotation.delay_secs`.
    CancelRotation {
        #[command(subcommand)]
        step: CancelStep,
    },
    /// Drop a pending rotation of either kind by a PQ guardian quorum (`CancelRotationQuorum`,
    /// v0.8.11): from the chain's second hardening height the only cancel of a pending pause-key
    /// rotation. Same three steps as `rotate-pq`: `message`, one `sign` per guardian, `submit`.
    CancelRotationQuorum {
        #[command(subcommand)]
        step: QuorumCancelStep,
    },
}

#[derive(Subcommand)]
enum QuorumCancelStep {
    /// Print the hex cancel message for the chain's current `rotation_nonce`.
    Message {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign it with one current PQ guardian's key file and print `index:signature`.
    Sign {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        index: u8,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Assemble and send the cancel from the collected lines (`@file` or the text itself).
    Submit {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long)]
        quorum: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        no_wait: bool,
    },
}

/// The new keys a rotation brings in: each a hex public key of any scheme, or `@path` to a file
/// holding one in hex, or a key file (its public key is read; the seed is never needed).
#[derive(clap::Args, Clone)]
struct NewKeys {
    /// Repeat once per key, in the new set's index order (one for a pause key).
    #[arg(long = "new-key", required = true)]
    new_key: Vec<String>,
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
}

#[derive(Subcommand)]
enum RotateStep {
    /// Print the hex rotation message for the chain's current `rotation_nonce`.
    Message {
        #[command(flatten)]
        keys: NewKeys,
    },
    /// Sign the message with one key file and print `index:signature`. A current PQ guardian
    /// signs for the quorum (`--index` its place in the current set); with `--possession` a NEW
    /// key signs to prove it is held (`--index` its place in the new set, 0 for a pause key).
    Sign {
        #[command(flatten)]
        keys: NewKeys,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        index: u8,
        #[arg(long)]
        possession: bool,
    },
    /// Assemble and send the rotation from the collected lines (`@file` or the text itself).
    /// With `--possession` the `…V2` action is sent; without it, the v1 action.
    Submit {
        #[command(flatten)]
        keys: NewKeys,
        #[arg(long)]
        quorum: String,
        #[arg(long)]
        possession: Option<String>,
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Subcommand)]
enum CancelStep {
    /// Sign the cancel message with the current pause key and print `0:signature`.
    Sign {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Send the cancel with the signature `sign` printed (`@file` or the text itself).
    Submit {
        #[arg(long, value_parser = ["pq", "pause"])]
        kind: String,
        #[arg(long)]
        signature: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        no_wait: bool,
    },
}

/// `@path` reads the file; anything else is the text itself.
fn text_arg(arg: &str) -> Result<String> {
    match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("reading {path}")),
        None => Ok(arg.to_string()),
    }
}

/// One `--new-key`: a key file (its public key), or hex inline or behind `@path`.
fn parse_new_key(arg: &str) -> Result<randprotocol_core::PublicKey> {
    if let Some(path) = arg.strip_prefix('@') {
        if let Ok(kp) = load_keypair(std::path::Path::new(path)) {
            return Ok(kp.public_key().clone());
        }
    }
    let text = text_arg(arg)?;
    let text = text.trim();
    randprotocol_core::PublicKey::from_hex(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|e| anyhow::anyhow!("--new-key {arg:.24}…: not a Dilithium2 public key or key file: {e}"))
}

/// What every bridge-gov step reads from the node: the chain id, its binding domain (BIND-1),
/// the bridge's `rotation_nonce`, its current PQ set and pause key.
struct GovView {
    chain_id: u64,
    domain: randprotocol_core::BindingDomain,
    nonce: u64,
    pq_guardians: Vec<randprotocol_core::PublicKey>,
    pause_key: Option<randprotocol_core::PublicKey>,
    needs_possession: bool,
}

async fn gov_view(rpc: &RpcClient) -> Result<GovView> {
    let chain_id = rpc.chain_id().await?;
    let domain = rpc.binding_domain(chain_id).await?;
    let state = rpc.bridge_state().await?;
    anyhow::ensure!(state["enabled"] == serde_json::Value::Bool(true), "this chain has no bridge");
    anyhow::ensure!(!state["rules_v2"].is_null(), "this chain has no bridge rules v2: it has no rotations");
    let key = |v: &serde_json::Value| randprotocol_core::PublicKey::from_hex(v.as_str().unwrap_or_default()).map_err(|e| anyhow::anyhow!("{e}"));
    Ok(GovView {
        chain_id,
        domain,
        nonce: state["rotation_nonce"].as_u64().context("the node serves no rotation_nonce")?,
        pq_guardians: state["pq_guardians"].as_array().context("the node serves no pq_guardians")?.iter().map(key).collect::<Result<_>>()?,
        pause_key: match &state["pause_key"] {
            serde_json::Value::Null => None,
            k => Some(key(k)?),
        },
        needs_possession: state["rotation_rules"]["needs_possession"].as_bool() == Some(true),
    })
}

async fn bridge_gov(cmd: BridgeGovCmd) -> Result<()> {
    use randprotocol_core::bridge::RotationKind;
    use randprotocol_node::bridge_gov_tool as tool;
    let rotation_of = |pause: bool, keys: &NewKeys| -> Result<tool::Rotation> {
        let parsed = keys.new_key.iter().map(|k| parse_new_key(k)).collect::<Result<Vec<_>>>()?;
        if pause {
            anyhow::ensure!(parsed.len() == 1, "a pause-key rotation names exactly one --new-key");
            Ok(tool::Rotation::Pause(parsed[0].clone()))
        } else {
            Ok(tool::Rotation::Pq(parsed))
        }
    };
    let (pause, step) = match cmd {
        BridgeGovCmd::RotatePq { step } => (false, step),
        BridgeGovCmd::RotatePause { step } => (true, step),
        BridgeGovCmd::CancelRotationQuorum { step } => {
            let kind_of = |k: &str| if k == "pause" { RotationKind::PauseKey } else { RotationKind::PqGuardians };
            match step {
                QuorumCancelStep::Message { kind, rpc } => {
                    let v = gov_view(&RpcClient::new(rpc)).await?;
                    eprintln!("chain {} rotation_nonce {}", v.chain_id, v.nonce);
                    println!("{}", hex::encode(tool::cancel_quorum_message(&v.domain, v.chain_id, v.nonce, kind_of(&kind))));
                }
                QuorumCancelStep::Sign { kind, key, index, rpc } => {
                    let v = gov_view(&RpcClient::new(rpc)).await?;
                    let m = tool::cancel_quorum_message(&v.domain, v.chain_id, v.nonce, kind_of(&kind));
                    let expected = v.pq_guardians.get(index as usize).with_context(|| format!("there is no PQ guardian at index {index}"))?;
                    println!("{}", tool::sign_line(&load_keypair(&key)?, index, &m, Some(expected))?);
                }
                QuorumCancelStep::Submit { kind, quorum, rpc, no_wait } => {
                    let client = RpcClient::new(rpc.clone());
                    let v = gov_view(&client).await?;
                    let lines = tool::parse_signature_lines(&text_arg(&quorum)?)?;
                    let action = tool::assemble_quorum_cancel(kind_of(&kind), v.nonce, lines);
                    let args = StakingArgs { key: PathBuf::new(), rpc, no_wait };
                    submit_staking(&args, v.chain_id, action, "quorum rotation cancel").await?;
                }
            }
            return Ok(());
        }
        BridgeGovCmd::CancelRotation { step } => {
            let kind_of = |k: &str| if k == "pause" { RotationKind::PauseKey } else { RotationKind::PqGuardians };
            match step {
                CancelStep::Sign { kind, key, rpc } => {
                    let v = gov_view(&RpcClient::new(rpc)).await?;
                    let m = tool::cancel_message(&v.domain, v.chain_id, v.nonce, kind_of(&kind));
                    println!("{}", tool::sign_line(&load_keypair(&key)?, 0, &m, v.pause_key.as_ref())?);
                }
                CancelStep::Submit { kind, signature, rpc, no_wait } => {
                    let client = RpcClient::new(rpc.clone());
                    let v = gov_view(&client).await?;
                    let action = tool::assemble_cancel(kind_of(&kind), v.nonce, &text_arg(&signature)?)?;
                    let args = StakingArgs { key: PathBuf::new(), rpc, no_wait };
                    submit_staking(&args, v.chain_id, action, "rotation cancel").await?;
                }
            }
            return Ok(());
        }
    };
    match step {
        RotateStep::Message { keys } => {
            let v = gov_view(&RpcClient::new(keys.rpc.clone())).await?;
            let m = tool::rotation_message(&v.domain, v.chain_id, v.nonce, &rotation_of(pause, &keys)?);
            eprintln!("chain {} rotation_nonce {}{}", v.chain_id, v.nonce, if v.needs_possession { " (possession required)" } else { "" });
            println!("{}", hex::encode(m));
        }
        RotateStep::Sign { keys, key, index, possession } => {
            let v = gov_view(&RpcClient::new(keys.rpc.clone())).await?;
            let rotation = rotation_of(pause, &keys)?;
            let m = tool::rotation_message(&v.domain, v.chain_id, v.nonce, &rotation);
            let expected = match (&rotation, possession) {
                (tool::Rotation::Pq(new), true) => new.get(index as usize).cloned(),
                (tool::Rotation::Pause(new), true) => Some(new.clone()),
                (_, false) => v.pq_guardians.get(index as usize).cloned(),
            }
            .with_context(|| format!("there is no key at index {index}"))?;
            println!("{}", tool::sign_line(&load_keypair(&key)?, index, &m, Some(&expected))?);
        }
        RotateStep::Submit { keys, quorum, possession, no_wait } => {
            let v = gov_view(&RpcClient::new(keys.rpc.clone())).await?;
            let rotation = rotation_of(pause, &keys)?;
            let m = tool::rotation_message(&v.domain, v.chain_id, v.nonce, &rotation);
            let possession = match possession {
                Some(p) => tool::parse_signature_lines(&text_arg(&p)?)?,
                None => Vec::new(),
            };
            anyhow::ensure!(
                possession.is_empty() != v.needs_possession,
                "this chain {} a proof of possession: {} --possession",
                if v.needs_possession { "requires" } else { "does not take" },
                if v.needs_possession { "pass" } else { "drop" }
            );
            let action = tool::assemble_rotation(rotation, v.nonce, tool::parse_signature_lines(&text_arg(&quorum)?)?, possession, &m)?;
            let args = StakingArgs { key: PathBuf::new(), rpc: keys.rpc, no_wait };
            submit_staking(&args, v.chain_id, action, if pause { "pause-key rotation" } else { "PQ guardian rotation" }).await?;
        }
    }
    Ok(())
}

/// `rand-node vesting …` (genesis vesting).
#[derive(Subcommand)]
enum AdmitCmd {
    /// Sign this validator's vote to admit `--candidate` and print it as one line,
    /// `<voter public key hex>:<signature hex>`, for whoever runs `admit submit`. Reads no node:
    /// the vote is over the genesis hash and the candidate's address, nothing else.
    Sign {
        /// The candidate: its validator public key in hex, the registration blob `rand-node
        /// register` printed for it, or a file holding either.
        #[arg(long)]
        candidate: String,
        /// This validator's key file — a key in the chain's voting set.
        #[arg(long)]
        key: PathBuf,
        /// The chain's genesis hash, 64 hex characters (`rand-node init` prints it; a node
        /// serves it as `rand_getGenesisHash`). A vote is good on exactly this chain.
        #[arg(long)]
        genesis_hash: String,
        /// Vote instead to raise the candidate's stake ceiling to this many RAND (`AdmitStake`,
        /// v0.8.11): from the second hardening height a top-up past twice the voting set's
        /// median weight needs one.
        #[arg(long)]
        ceiling: Option<String>,
    },
    /// Assemble validators' votes into one `AdmitValidator` and submit it. Each vote is checked
    /// here against the node's genesis hash first; the chain then needs the voters to hold more
    /// than two thirds of the voting set's weight. Bundle-less and fee-less: no wallet needed.
    Submit {
        /// The candidate, as for `admit sign`.
        #[arg(long)]
        candidate: String,
        /// One vote, as `admit sign` printed it; repeat for each voter.
        #[arg(long = "signature", required = true, value_name = "KEY:SIGNATURE")]
        signatures: Vec<String>,
        /// Submit an `AdmitStake` to this ceiling in RAND instead (the votes `admit sign
        /// --ceiling` printed for the same amount).
        #[arg(long)]
        ceiling: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Return once the node accepts the transaction instead of waiting for it to commit.
        #[arg(long)]
        no_wait: bool,
    },
}

/// `rand-node price …` (`fees.usd_subsidy`).
#[derive(Subcommand)]
enum BeaconCmd {
    /// Create `<datadir>/beacon.seed.json` (mode 0600; refuses to overwrite) with one fresh hash
    /// chain for this validator on this chain, and print its commitment — the 64 hex characters
    /// the genesis `beacon` section lists for this validator. The file is secret, and bound to
    /// this chain id and this validator: never copy it to another host.
    Init {
        #[arg(long)]
        datadir: PathBuf,
        /// The validator's key file (its address is hashed into every link).
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        chain_id: u64,
        /// Links in the chain: one per block this validator proposes. The default lasts about
        /// 1.7 years at 26 validators and 2 s blocks. Not consensus.
        #[arg(long, default_value_t = randprotocol_core::ledger::beacon::DEFAULT_SEED_LINKS)]
        links: u64,
    },
    /// Print the newest commitment in `<datadir>/beacon.seed.json`. Reads no node.
    Commitment {
        #[arg(long)]
        datadir: PathBuf,
    },
    /// Add a fresh chain to `<datadir>/beacon.seed.json` (creating the file if there is none;
    /// older seeds are kept), sign a `BeaconCommit` for its commitment with the validator key
    /// and submit it. Fee-less: no wallet needed. The new commitment is in force
    /// `beacon.commit_delay_blocks` after the block that includes it; until then the old chain
    /// (if the file still holds its seed) keeps opening this validator's blocks.
    Recommit {
        #[arg(long)]
        datadir: PathBuf,
        #[arg(long, default_value_t = randprotocol_core::ledger::beacon::DEFAULT_SEED_LINKS)]
        links: u64,
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Compare `<datadir>/beacon.seed.json` with the chain (`rand_getBeacon`): the commitment in
    /// force and any pending one, whether a seed in the file opens each, and how many reveals
    /// are left. Exits non-zero when no seed opens the commitment this validator's next block
    /// needs — the validator is missing its slots.
    Status {
        #[arg(long)]
        datadir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
}

#[derive(Subcommand)]
enum PriceCmd {
    /// Show the chain's voted price, when it was set, its nonce, and whether it is fresh for the
    /// next block (`rand_getRandPrice`), with the next nonce a vote must carry.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign this validator's vote to set the price to `--price` dollars per RAND at update
    /// `--nonce`, and print it as one line, `<voter public key hex>:<signature hex>` — save it as
    /// a vote file for whoever runs `price submit`. Reads no node.
    Sign {
        /// The price in dollars per RAND, e.g. 0.15 (at most six decimals).
        #[arg(long)]
        price: String,
        /// The update's nonce: the chain's current nonce plus one (`price status` prints it).
        #[arg(long)]
        nonce: u64,
        /// This validator's key file — a key in the chain's voting set.
        #[arg(long)]
        key: PathBuf,
        /// The chain's genesis hash, 64 hex characters (`rand_getGenesisHash`). A vote is good on
        /// exactly this chain, for exactly this price and nonce.
        #[arg(long)]
        genesis_hash: String,
    },
    /// Assemble validators' votes into one `SetRandPrice` and submit it. Each vote is checked here
    /// against the node's genesis hash and the nonce against the node's next one; the chain then
    /// needs the voters to hold more than two thirds of the voting set's weight and the price to
    /// be within a factor of two of the current one. Bundle-less and fee-less: no wallet needed.
    Submit {
        /// The price in dollars per RAND, exactly as the votes signed it.
        #[arg(long)]
        price: String,
        /// The update's nonce, as the votes signed it.
        #[arg(long)]
        nonce: u64,
        /// One vote line as `price sign` printed it, or a file of such lines; repeat for each.
        #[arg(long = "signature", required = true, value_name = "KEY:SIGNATURE|FILE")]
        signatures: Vec<String>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Return once the node accepts the transaction instead of waiting for it to commit.
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Subcommand)]
enum VestingCmd {
    /// Show an entry: its terms, what has vested, what is claimable now.
    Status {
        /// The entry id, 64 hex characters.
        entry: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Claim unlocked RAND into a note at `--to`, less the 0.001 RAND base the block's proposer
    /// is paid. Signed by the beneficiary key.
    Claim {
        /// The entry id, 64 hex characters.
        #[arg(long)]
        entry: String,
        /// The `rand1…` address the note is paid to — inside what the key signs. A `rand2…` /
        /// `rand3…` (ML-KEM-1024 / hybrid) address is read too; the chain admits one only from
        /// its KEM activation height.
        #[arg(long)]
        to: String,
        /// Amount in RAND; or `--all` for everything claimable now.
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        amount: Option<String>,
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Revoke a revocable entry: its unvested part is paid to the treasury the entry names in
    /// genesis and the entry is frozen. A revoke is signed by a threshold of the entry's revoker
    /// keys (audit v6, STAKE-3), so it is three steps, like a multisig: `prepare` writes the
    /// revoke, each revoker runs `sign` on that file, and `submit` sends it with the signatures.
    Revoke {
        #[command(subcommand)]
        cmd: RevokeCmd,
    },
    /// Bond an irrevocable entry's locked RAND as `--validator`'s stake (SAFT Schedule 2 §4).
    /// A validator not yet in the register needs `--registration` (what `rand-node register`
    /// prints for it).
    Bond {
        #[arg(long)]
        entry: String,
        /// The validator's address (base58).
        #[arg(long)]
        validator: String,
        /// Amount in RAND.
        amount: String,
        #[arg(long)]
        registration: Option<String>,
        #[command(flatten)]
        staking: StakingArgs,
    },
    /// Take bonded RAND back into the lock (claimable again after the unbonding epochs).
    Unbond {
        #[arg(long)]
        entry: String,
        /// Amount in RAND.
        amount: String,
        #[command(flatten)]
        staking: StakingArgs,
    },
}

/// `rand-node vesting revoke …` (audit v6, STAKE-3): a revoke needs a threshold of the entry's
/// revokers over one message, and that message holds a random blinding and a sealed envelope, so
/// the revoke is written once (`prepare`) and every revoker signs that file (`sign`).
#[derive(Subcommand)]
enum RevokeCmd {
    /// Write the revoke every revoker signs: the entry, the amount (what will still be unvested
    /// `--margin-secs` after the head, so a revoke that lands a little later still fits — the
    /// revoke takes the whole unvested part either way, and what the note leaves behind is
    /// swept by preparing again once the entry is revoked), the revokers' nonce, the treasury
    /// note and its envelope. Needs no key. The note's `time` is the head height, so the
    /// signatures must be gathered and submitted within the chain's time window (256 blocks) —
    /// prepare again if that passes.
    Prepare {
        #[arg(long)]
        entry: String,
        #[arg(long, default_value_t = 600)]
        margin_secs: u64,
        /// Where the revoke is written (an existing file is refused).
        #[arg(long, default_value = "revoke.json")]
        out: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign a prepared revoke with one revoker key and print `<index>:<signature hex>` — what
    /// `submit --signature` takes. Offline: it reads only the file and the key. It prints what
    /// is being signed on stderr; compare the treasury with the genesis file before trusting it.
    Sign {
        #[arg(long)]
        proposal: PathBuf,
        /// One of the entry's revoker keys.
        #[arg(long)]
        key: PathBuf,
        /// This key's position in the entry's `revokers` list. Default: looked up in the list
        /// the prepared file carries.
        #[arg(long)]
        index: Option<u8>,
    },
    /// Send a prepared revoke with at least the entry's threshold of signatures.
    Submit {
        #[arg(long)]
        proposal: PathBuf,
        /// A `sign` step's output; repeatable, one per revoker.
        #[arg(long = "signature", required = true, value_name = "INDEX:HEX")]
        signatures: Vec<String>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Return once the node accepts the transaction instead of waiting for it to commit.
        #[arg(long)]
        no_wait: bool,
    },
}

/// A prepared revoke (`rand-node vesting revoke prepare`): every field of the message the
/// revokers sign, as text, so the file can be read before it is signed. `revokers` and
/// `threshold` are the node's word at `prepare` — a convenience for `sign`'s index lookup, not
/// part of what is signed (a wrong list yields a signature the chain refuses, nothing worse).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeProposal {
    chain_id: u64,
    /// The genesis hash, hex.
    genesis: String,
    /// The entry id, hex.
    entry: String,
    /// The gross amount revoked, in units, a decimal string.
    unvested: String,
    nonce: u64,
    /// The treasury, `rand1…`.
    to: String,
    time: u32,
    /// The note's blinding, hex.
    r: String,
    /// `bincode(Envelope)`, hex.
    envelope: String,
    #[serde(default)]
    revokers: Vec<String>,
    #[serde(default)]
    threshold: u8,
}

/// A [`RevokeProposal`]'s fields as the types the ledger reads.
struct RevokeParts {
    chain_id: u64,
    genesis: randprotocol_core::Hash,
    entry: [u8; 32],
    unvested: u64,
    nonce: u64,
    to: ShieldedAddress,
    time: u32,
    r: randprotocol_core::notes::Word8,
    envelope: Envelope,
}

impl RevokeProposal {
    /// Seal the treasury note and write the revoke down.
    #[allow(clippy::too_many_arguments)]
    fn new(
        chain_id: u64,
        genesis: &randprotocol_core::Hash,
        entry: &[u8; 32],
        unvested: u64,
        nonce: u64,
        to: &ShieldedAddress,
        time: u32,
        format: EnvelopeFormat,
    ) -> Result<RevokeProposal> {
        let base = randprotocol_core::gas::BUNDLE_BASE;
        anyhow::ensure!(unvested > base, "a revoke pays the {} RAND bundle base out of its amount", format_amount(base));
        let (note, envelope) = sealed_vesting_note(to, unvested - base, time, format)?;
        Ok(RevokeProposal {
            chain_id,
            genesis: genesis.to_hex(),
            entry: hex::encode(entry),
            unvested: unvested.to_string(),
            nonce,
            to: to.to_string(),
            time,
            r: word8_to_hex(&note.r),
            envelope: hex::encode(bincode::serialize(&envelope).context("encoding the envelope")?),
            revokers: Vec::new(),
            threshold: 0,
        })
    }

    fn read(path: &std::path::Path) -> Result<RevokeProposal> {
        serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
            .with_context(|| format!("{} is not a prepared revoke", path.display()))
    }

    fn parts(&self) -> Result<RevokeParts> {
        Ok(RevokeParts {
            chain_id: self.chain_id,
            genesis: randprotocol_core::Hash::from_hex(&self.genesis).map_err(|e| anyhow::anyhow!("genesis: {e}"))?,
            entry: parse_entry_id(&self.entry)?,
            unvested: self.unvested.parse().with_context(|| format!("unvested: {} is not an amount in units", self.unvested))?,
            nonce: self.nonce,
            to: ShieldedAddress::parse(&self.to).map_err(|e| anyhow::anyhow!("to: {e}"))?,
            time: self.time,
            r: randprotocol_core::notes::word8_from_hex(&self.r).context("r: not a 32-byte hex blinding")?,
            envelope: bincode::deserialize(&hex::decode(&self.envelope).context("envelope: not hex")?).context("envelope: not an envelope")?,
        })
    }

    /// One revoker's signature over this revoke, as `<index>:<signature hex>`. `index` absent,
    /// the key is looked up in the file's `revokers`.
    fn sign(&self, kp: &Keypair, index: Option<u8>) -> Result<String> {
        let index = match index {
            Some(i) => i,
            None => {
                let me = kp.address().to_base58();
                let at = self.revokers.iter().position(|r| *r == me).with_context(|| {
                    format!("this key ({me}) is not among the revokers the prepared file lists; pass --index if the file's list is wrong")
                })?;
                at as u8
            }
        };
        let signature = kp.sign(self.parts()?.message().as_bytes());
        Ok(format!("{index}:{}", hex::encode(signature.as_bytes())))
    }

    /// The transaction's action with `signatures` (each a `sign` step's output), in index
    /// order. Refuses what the chain would: a position named twice.
    fn action(&self, signatures: &[String]) -> Result<randprotocol_core::Action> {
        use randprotocol_core::types::actions::RevokerSignature;
        let mut list = Vec::with_capacity(signatures.len());
        for s in signatures {
            let (index, sig) = s.trim().split_once(':').with_context(|| format!("--signature takes <index>:<hex>, got {s}"))?;
            let index: u8 = index.parse().with_context(|| format!("--signature index: {index}"))?;
            let signature = randprotocol_core::crypto::Signature::from_bytes(&hex::decode(sig).context("--signature: not hex")?)
                .map_err(|e| anyhow::anyhow!("--signature {index}: {e}"))?;
            anyhow::ensure!(list.iter().all(|x: &RevokerSignature| x.index != index), "revoker {index} is given twice");
            list.push(RevokerSignature { index, signature });
        }
        list.sort_by_key(|x| x.index);
        let p = self.parts()?;
        Ok(randprotocol_core::Action::RevokeVesting {
            entry: p.entry,
            unvested: p.unvested,
            nonce: p.nonce,
            to: p.to,
            time: p.time,
            r: p.r,
            envelope: p.envelope,
            signatures: list,
        })
    }
}

impl RevokeParts {
    fn message(&self) -> randprotocol_core::Hash {
        randprotocol_core::types::actions::revoke_vesting_message(
            &self.genesis,
            self.chain_id,
            &self.entry,
            self.unvested,
            self.nonce,
            &self.to,
            self.time,
            &self.r,
            &self.envelope,
        )
    }
}

/// The `--vesting` file: the section, its rules (`VestingConfig::check`), and — what the core
/// crate cannot test — that every treasury's ML-KEM key decodes, so the revoke that pays it can
/// be sealed at all.
fn read_vesting_config(path: &std::path::Path) -> Result<randprotocol_core::ledger::vesting::VestingConfig> {
    let cfg: randprotocol_core::ledger::vesting::VestingConfig =
        serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
            .with_context(|| format!("{} is not a valid vesting config", path.display()))?;
    cfg.check().map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    for e in &cfg.entries {
        if let Some(t) = e.treasury_address() {
            randprotocol_zkvm::address::to_research(&t)
                .map_err(|why| anyhow::anyhow!("{}: entry {}: the treasury cannot be sealed to: {why}", path.display(), hex::encode(e.id)))?;
        }
    }
    Ok(cfg)
}

/// A 64-hex vesting entry id.
fn parse_entry_id(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("{s} is not a vesting entry id (64 hex characters)"))
}

/// `rand-node multisig …` (spec 2026-10-08 §7): the bundle-less half of multisig accounts.
#[derive(Subcommand)]
enum MultisigCmd {
    /// Derive an account id offline: `blake3("rand-multisig-id-1", chain_id ‖ salt ‖ threshold ‖
    /// n ‖ keys)`, the id `rand-node genesis --multisig` prints and `rand multisig create` names.
    /// The signers' order is part of it (a signature names its signer by position).
    Id {
        /// 32 bytes, 64 hex characters.
        #[arg(long)]
        salt: String,
        #[arg(long)]
        threshold: u8,
        /// A public key (Dilithium2 or a tagged ML-DSA key), hex; repeatable, in the account's order.
        #[arg(long = "signer", required = true, value_name = "PUBKEY_HEX")]
        signers: Vec<String>,
        /// The chain the account lives on: the same inputs name another account on another chain.
        #[arg(long)]
        chain_id: u64,
    },
    /// The account as the node serves it (`rand_getMultisig`): signers, threshold, nonce, vault.
    Status {
        /// The account id, 64 hex characters.
        account: String,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Pay out of an account into shielded notes: `prepare`, `sign` (per signer), `submit`.
    Pay {
        #[command(subcommand)]
        cmd: PayCmd,
    },
    /// Replace an account's signer set and threshold (the id does not change): `prepare`,
    /// `sign` (per current signer), `submit`.
    Rotate {
        #[command(subcommand)]
        cmd: RotateCmd,
    },
}

/// `rand-node multisig pay …`: a payment's message holds every payout's sealed note (blinding and
/// envelope), so it is written once (`prepare`) and every signer signs that file (`sign`).
#[derive(Subcommand)]
enum PayCmd {
    /// Write the payment every signer signs: the account, its nonce, the head height as the
    /// notes' `time`, and each payout's note sealed to its recipient. Needs no key. The account
    /// also pays the bundle base in RAND out of its vault. The signatures must be gathered and
    /// submitted within the chain's time window (256 blocks unless the genesis sets
    /// `proof_window_blocks`; `prepare` prints it) — prepare again if that passes.
    Prepare {
        /// The account id, 64 hex characters.
        #[arg(long)]
        account: String,
        /// A recipient (`rand1…`); repeatable, one per payout, paired in order with `--amount`
        /// (and `--asset`, when given).
        #[arg(long = "to", required = true, value_name = "RAND1_ADDRESS")]
        to: Vec<String>,
        /// The payout's amount in its asset's display units, one per `--to`: RAND at nine decimals
        /// (`1.5` is 1.5 RAND), a token at its registry row's own `decimals`, read from the node.
        #[arg(long = "amount", required = true)]
        amount: Vec<String>,
        /// The payout's asset (0 is RAND). Omitted: every payout is RAND; given, once per `--to`.
        #[arg(long = "asset")]
        asset: Vec<u32>,
        /// Where the payment is written (an existing file is refused).
        #[arg(long, default_value = "pay.json")]
        out: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign a prepared payment with one signer key and print `<index>:<signature hex>` — what
    /// `submit --signature` takes. Offline: it reads only the file and the key. It prints what is
    /// being signed on stderr; check every recipient before trusting it.
    Sign {
        #[arg(long)]
        proposal: PathBuf,
        /// One of the account's signer keys (a `rand-node keygen` file).
        #[arg(long)]
        key: PathBuf,
        /// This key's position in the account's `signers`. Default: looked up in the list the
        /// prepared file carries.
        #[arg(long)]
        index: Option<u8>,
    },
    /// Send a prepared payment with at least the account's threshold of signatures.
    Submit {
        #[arg(long)]
        proposal: PathBuf,
        /// A `sign` step's output; repeatable, one per signer.
        #[arg(long = "signature", required = true, value_name = "INDEX:HEX")]
        signatures: Vec<String>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        /// Return once the node accepts the transaction instead of waiting for it to commit.
        #[arg(long)]
        no_wait: bool,
    },
}

/// `rand-node multisig rotate …`: the payment's three steps for a new signer set. The current
/// set signs its own replacement; fee-less.
#[derive(Subcommand)]
enum RotateCmd {
    /// Write the rotation every current signer signs: the account, its nonce, the new set and
    /// threshold (checked as at creation). Needs no key.
    Prepare {
        /// The account id, 64 hex characters.
        #[arg(long)]
        account: String,
        /// A new signer's public key (any scheme), hex; repeatable, in the new order.
        #[arg(long = "signer", required = true, value_name = "PUBKEY_HEX")]
        signers: Vec<String>,
        /// The new threshold.
        #[arg(long)]
        threshold: u8,
        /// Where the rotation is written (an existing file is refused).
        #[arg(long, default_value = "rotate.json")]
        out: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
    },
    /// Sign a prepared rotation with one current signer key; prints `<index>:<signature hex>`.
    Sign {
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        index: Option<u8>,
    },
    /// Send a prepared rotation with at least the account's current threshold of signatures.
    Submit {
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long = "signature", required = true, value_name = "INDEX:HEX")]
        signatures: Vec<String>,
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        no_wait: bool,
    },
}

/// One payout of a [`PayProposal`], as text.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PayoutText {
    asset: u32,
    /// In units, a decimal string.
    amount: String,
    /// The recipient, `rand1…`.
    to: String,
    /// The note's blinding, hex.
    r: String,
    /// `bincode(Envelope)`, hex.
    envelope: String,
    /// The asset's display decimals and symbol, the node's word at `prepare` — so the offline
    /// `sign` shows a token payout in the token's own units. Not signed: `amount` (units) is what
    /// the chain checks, and the shown line carries the units too, so a wrong figure here is
    /// visible next to the right one. Absent in a file written before the fields existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decimals: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    symbol: Option<String>,
}

impl PayoutText {
    /// The amount as `prepare` and `sign` show it: `500.000000 zUSD (500000000 units)` at the
    /// recorded decimals; RAND at its nine whatever the file says; a token without recorded
    /// decimals in units only, never at RAND's scale.
    fn shown(&self) -> String {
        let units: u64 = match self.amount.parse() {
            Ok(u) => u,
            Err(_) => return format!("{} (not an amount in units) of asset {}", self.amount, self.asset),
        };
        match (self.asset, self.decimals, &self.symbol) {
            (0, _, _) => wallet::display_amount(units, 9, "RAND"),
            (_, Some(d), Some(sym)) => wallet::display_amount(units, d, &randprotocol_client::memo_display::sanitize(sym)),
            (asset, _, _) => format!("{units} units of asset {asset} (no decimals recorded)"),
        }
    }
}

/// A `--amount` in its asset's display units: RAND through [`parse_amount`] (nine decimals), a
/// token at its registry row's `decimals`.
fn payout_units(text: &str, asset: u32, decimals: u8) -> Result<u64> {
    if asset == 0 {
        Ok(parse_amount(text)?)
    } else {
        wallet::parse_decimal(text, decimals)
    }
}

/// A prepared payment (`rand-node multisig pay prepare`): every field of the message the signers
/// sign, as text, so the file can be read before it is signed. `signers` (public keys, hex) and
/// `threshold` are the node's word at `prepare` — a convenience for `sign`'s index lookup, not
/// part of what is signed (a wrong list yields a signature the chain refuses, nothing worse).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PayProposal {
    chain_id: u64,
    /// The genesis hash, hex.
    genesis: String,
    /// The account id, hex.
    account: String,
    nonce: u64,
    time: u32,
    pays: Vec<PayoutText>,
    #[serde(default)]
    signers: Vec<String>,
    #[serde(default)]
    threshold: u8,
}

/// A [`PayProposal`]'s fields as the types the ledger reads.
struct PayParts {
    chain_id: u64,
    genesis: randprotocol_core::Hash,
    account: [u8; 32],
    nonce: u64,
    time: u32,
    pays: Vec<randprotocol_core::ledger::program_state::Payout>,
}

impl PayProposal {
    /// Seal each payout's note (`(recipient, amount, asset)`) and write the payment down.
    fn new(
        chain_id: u64,
        genesis: &randprotocol_core::Hash,
        account: &[u8; 32],
        nonce: u64,
        time: u32,
        payouts: &[(ShieldedAddress, u64, u32)],
        format: EnvelopeFormat,
    ) -> Result<PayProposal> {
        use randprotocol_core::ledger::multisig::MAX_PAYOUTS;
        anyhow::ensure!(
            (1..=MAX_PAYOUTS).contains(&payouts.len()),
            "a payment has 1 to {MAX_PAYOUTS} payouts, not {}",
            payouts.len()
        );
        let mut pays = Vec::with_capacity(payouts.len());
        for (to, amount, asset) in payouts {
            anyhow::ensure!(*amount > 0, "a payout of zero to {to}");
            let (note, envelope) = sealed_payout_note(to, *amount, *asset, time, format)?;
            pays.push(PayoutText {
                asset: *asset,
                amount: amount.to_string(),
                to: to.to_string(),
                r: word8_to_hex(&note.r),
                envelope: hex::encode(bincode::serialize(&envelope).context("encoding the envelope")?),
                decimals: (*asset == 0).then_some(9),
                symbol: (*asset == 0).then(|| "RAND".to_string()),
            });
        }
        Ok(PayProposal {
            chain_id,
            genesis: genesis.to_hex(),
            account: hex::encode(account),
            nonce,
            time,
            pays,
            signers: Vec::new(),
            threshold: 0,
        })
    }

    fn read(path: &std::path::Path) -> Result<PayProposal> {
        serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
            .with_context(|| format!("{} is not a prepared multisig payment", path.display()))
    }

    /// Record each token payout's display decimals and symbol (`asset → (decimals, symbol)`,
    /// [`wallet::asset_units`]); RAND keeps its nine.
    fn set_units(&mut self, units: &std::collections::BTreeMap<u32, (u8, String)>) -> Result<()> {
        for p in self.pays.iter_mut().filter(|p| p.asset != 0) {
            let (d, sym) = units.get(&p.asset).with_context(|| format!("no decimals resolved for asset {}", p.asset))?;
            (p.decimals, p.symbol) = (Some(*d), Some(sym.clone()));
        }
        Ok(())
    }

    fn parts(&self) -> Result<PayParts> {
        use randprotocol_core::ledger::program_state::Payout;
        let mut pays = Vec::with_capacity(self.pays.len());
        for (i, p) in self.pays.iter().enumerate() {
            pays.push(Payout {
                asset: p.asset,
                amount: p.amount.parse().with_context(|| format!("payout {i}: {} is not an amount in units", p.amount))?,
                recipient: ShieldedAddress::parse(&p.to).map_err(|e| anyhow::anyhow!("payout {i}: to: {e}"))?,
                r: randprotocol_core::notes::word8_from_hex(&p.r).with_context(|| format!("payout {i}: r: not a 32-byte hex blinding"))?,
                envelope: bincode::deserialize(&hex::decode(&p.envelope).with_context(|| format!("payout {i}: envelope: not hex"))?)
                    .with_context(|| format!("payout {i}: envelope: not an envelope"))?,
            });
        }
        Ok(PayParts {
            chain_id: self.chain_id,
            genesis: randprotocol_core::Hash::from_hex(&self.genesis).map_err(|e| anyhow::anyhow!("genesis: {e}"))?,
            account: parse_multisig_account(&self.account)?,
            nonce: self.nonce,
            time: self.time,
            pays,
        })
    }

    /// One signer's signature over this payment, as `<index>:<signature hex>`.
    fn sign(&self, kp: &Keypair, index: Option<u8>) -> Result<String> {
        sign_as_signer(kp, index, &self.signers, &self.parts()?.message())
    }

    /// The transaction's action with `signatures` (each a `sign` step's output), in index order.
    fn action(&self, signatures: &[String]) -> Result<randprotocol_core::Action> {
        let signatures = parse_signer_signatures(signatures)?;
        let p = self.parts()?;
        Ok(randprotocol_core::Action::MultisigPay { account: p.account, nonce: p.nonce, time: p.time, pays: p.pays, signatures })
    }
}

impl PayParts {
    fn message(&self) -> randprotocol_core::Hash {
        randprotocol_core::types::actions::multisig_pay_message(&self.genesis, self.chain_id, &self.account, self.nonce, self.time, &self.pays)
    }
}

/// A prepared rotation (`rand-node multisig rotate prepare`). `new_signers` / `new_threshold`
/// are what is signed; `signers` / `threshold` are the current set at `prepare`, for `sign`'s
/// index lookup only.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateProposal {
    chain_id: u64,
    /// The genesis hash, hex.
    genesis: String,
    /// The account id, hex.
    account: String,
    nonce: u64,
    /// The new set, public keys (any scheme), hex, in order.
    new_signers: Vec<String>,
    new_threshold: u8,
    #[serde(default)]
    signers: Vec<String>,
    #[serde(default)]
    threshold: u8,
}

impl RotateProposal {
    /// Write the rotation down, refusing a new set the chain would refuse.
    fn new(chain_id: u64, genesis: &randprotocol_core::Hash, account: &[u8; 32], nonce: u64, signers: &[PublicKey], threshold: u8) -> Result<RotateProposal> {
        randprotocol_core::ledger::multisig::check_signers(signers, threshold).map_err(|e| anyhow::anyhow!("the new signer set: {e}"))?;
        Ok(RotateProposal {
            chain_id,
            genesis: genesis.to_hex(),
            account: hex::encode(account),
            nonce,
            new_signers: signers.iter().map(|k| k.to_hex()).collect(),
            new_threshold: threshold,
            signers: Vec::new(),
            threshold: 0,
        })
    }

    fn read(path: &std::path::Path) -> Result<RotateProposal> {
        serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
            .with_context(|| format!("{} is not a prepared multisig rotation", path.display()))
    }

    fn new_keys(&self) -> Result<Vec<PublicKey>> {
        parse_public_keys(&self.new_signers)
    }

    fn message(&self) -> Result<randprotocol_core::Hash> {
        Ok(randprotocol_core::types::actions::multisig_rotate_message(
            &randprotocol_core::Hash::from_hex(&self.genesis).map_err(|e| anyhow::anyhow!("genesis: {e}"))?,
            self.chain_id,
            &parse_multisig_account(&self.account)?,
            self.nonce,
            &self.new_keys()?,
            self.new_threshold,
        ))
    }

    fn sign(&self, kp: &Keypair, index: Option<u8>) -> Result<String> {
        sign_as_signer(kp, index, &self.signers, &self.message()?)
    }

    fn action(&self, signatures: &[String]) -> Result<randprotocol_core::Action> {
        let signatures = parse_signer_signatures(signatures)?;
        Ok(randprotocol_core::Action::MultisigRotate {
            account: parse_multisig_account(&self.account)?,
            nonce: self.nonce,
            signers: self.new_keys()?,
            threshold: self.new_threshold,
            signatures,
        })
    }
}

/// `kp`'s signature over `message` as `<index>:<hex>`; `index` absent, the key is looked up in
/// `signers` (public keys, hex, the prepared file's copy of the account's list).
fn sign_as_signer(kp: &Keypair, index: Option<u8>, signers: &[String], message: &randprotocol_core::Hash) -> Result<String> {
    let index = match index {
        Some(i) => i,
        None => {
            let me = kp.public_key().to_hex();
            let at = signers.iter().position(|s| s.eq_ignore_ascii_case(&me)).with_context(|| {
                format!("this key ({}) is not among the signers the prepared file lists; pass --index if the file's list is wrong", kp.address().to_base58())
            })?;
            at as u8
        }
    };
    Ok(format!("{index}:{}", hex::encode(kp.sign(message.as_bytes()).as_bytes())))
}

/// `submit --signature` values (`<index>:<hex>`) as the action's list, in index order. Refuses
/// what the chain would: a position named twice.
fn parse_signer_signatures(signatures: &[String]) -> Result<Vec<randprotocol_core::types::actions::SignerSignature>> {
    use randprotocol_core::types::actions::SignerSignature;
    let mut list: Vec<SignerSignature> = Vec::with_capacity(signatures.len());
    for s in signatures {
        let (index, sig) = s.trim().split_once(':').with_context(|| format!("--signature takes <index>:<hex>, got {s}"))?;
        let index: u8 = index.parse().with_context(|| format!("--signature index: {index}"))?;
        let signature = randprotocol_core::crypto::Signature::from_bytes(&hex::decode(sig).context("--signature: not hex")?)
            .map_err(|e| anyhow::anyhow!("--signature {index}: {e}"))?;
        anyhow::ensure!(list.iter().all(|x| x.index != index), "signer {index} is given twice");
        list.push(SignerSignature { index, signature });
    }
    list.sort_by_key(|x| x.index);
    Ok(list)
}

fn parse_public_keys(keys: &[String]) -> Result<Vec<PublicKey>> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| PublicKey::from_hex(k.strip_prefix("0x").unwrap_or(k)).map_err(|e| anyhow::anyhow!("signer {i}: not a Dilithium2 public key: {e}")))
        .collect()
}

/// 32 bytes from 64 hex characters (an optional `0x`), `what` naming the field in the error.
fn parse_hex32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("{s} is not a {what} (64 hex characters)"))
}

fn parse_multisig_account(s: &str) -> Result<[u8; 32]> {
    parse_hex32(s, "multisig account id")
}

/// `rand-node multisig id`: the id from the command line's text, refusing a set the chain would.
fn multisig_id(chain_id: u64, salt: &str, threshold: u8, signers: &[String]) -> Result<[u8; 32]> {
    let salt = parse_hex32(salt, "salt")?;
    let keys = parse_public_keys(signers)?;
    randprotocol_core::ledger::multisig::check_signers(&keys, threshold).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(randprotocol_core::ledger::multisig::account_id(chain_id, &salt, threshold, &keys))
}

/// The note a multisig payout pays and the envelope that opens it: `to`, `PROGRAM_FROM`, the
/// amount, the asset, `time` — the five fields `program_state::payout_commitment` hashes, so the
/// chain's leaf is this note (`the_cli_payout_note_is_the_note_the_ledger_derives`). Sealed under
/// a throwaway sender key, as [`sealed_withdraw_note`]; no memo.
fn sealed_payout_note(to: &ShieldedAddress, amount: u64, asset: u32, time: u32, format: EnvelopeFormat) -> Result<(Note, Envelope)> {
    let note = Note::new(to.pk, randprotocol_core::ledger::program_state::PROGRAM_FROM, amount, asset, time);
    let throwaway = SpendKey::random().viewing_key();
    let envelope = randprotocol_zkvm::address::seal_note_as(format, &throwaway, to, &note, &TxKey::random(), "")
        .map_err(|e| anyhow::anyhow!("sealing the payout note to {to}: {e}"))?;
    Ok((note, envelope))
}

/// The `--multisig` file: the section and its rules (`MultisigConfig::check`) on this chain id —
/// the ids, and so the duplicate check, depend on it.
fn read_multisig_config(path: &std::path::Path, chain_id: u64) -> Result<randprotocol_core::ledger::multisig::MultisigConfig> {
    let cfg: randprotocol_core::ledger::multisig::MultisigConfig =
        serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?)
            .with_context(|| format!("{} is not a valid multisig config", path.display()))?;
    cfg.check(chain_id).map_err(|e| anyhow::anyhow!("{} is not a valid multisig config: {e}", path.display()))?;
    Ok(cfg)
}

/// The account as the node serves it (`rand_getMultisig`), refusing a chain without the section
/// and an id the register does not hold.
async fn multisig_account(rpc: &RpcClient, id: &[u8; 32]) -> Result<serde_json::Value> {
    let v = rpc.call("rand_getMultisig", serde_json::json!([hex::encode(id)])).await?;
    anyhow::ensure!(!v.is_null(), "no multisig account {} on this chain", hex::encode(id));
    anyhow::ensure!(v["enabled"] != serde_json::json!(false), "this chain has no multisig section");
    Ok(v)
}

/// The account's current signers (hex) and threshold from a `rand_getMultisig` reply.
fn multisig_signers(v: &serde_json::Value) -> (Vec<String>, u8) {
    let signers = v["signers"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
    (signers, v["threshold"].as_u64().unwrap_or(0) as u8)
}

/// Send a multisig transaction (bundle-less) after checking the node serves the chain it was
/// prepared for; wait for it to commit unless `no_wait`.
async fn submit_multisig(rpc: String, prepared_chain: u64, action: randprotocol_core::Action, what: &str, no_wait: bool) -> Result<()> {
    let rpc = RpcClient::new(rpc);
    let chain_id = rpc.chain_id().await?;
    anyhow::ensure!(chain_id == prepared_chain, "the {what} was prepared for chain {prepared_chain}, this node serves chain {chain_id}");
    let tx = randprotocol_core::Transaction { chain_id, bundle: None, action };
    let hash = rpc.send_transaction(&tx).await?;
    if no_wait {
        println!("submitted {what} {hash}");
    } else {
        let receipt = rpc.wait_for_transaction(&hash, wallet::COMMIT_TIMEOUT).await?;
        println!("submitted {what} {hash}\n  committed in block {}", receipt.height);
    }
    Ok(())
}

async fn multisig_cmd(cmd: MultisigCmd) -> Result<()> {
    match cmd {
        MultisigCmd::Id { salt, threshold, signers, chain_id } => {
            println!("{}", hex::encode(multisig_id(chain_id, &salt, threshold, &signers)?));
        }
        MultisigCmd::Status { account, rpc } => {
            let v = multisig_account(&RpcClient::new(rpc), &parse_multisig_account(&account)?).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        MultisigCmd::Pay { cmd } => match cmd {
            PayCmd::Prepare { account, to, amount, asset, out, rpc } => {
                anyhow::ensure!(!out.exists(), "{} exists: a prepared payment is never overwritten", out.display());
                anyhow::ensure!(to.len() == amount.len(), "{} --to and {} --amount: one amount per recipient", to.len(), amount.len());
                anyhow::ensure!(asset.is_empty() || asset.len() == to.len(), "{} --asset for {} --to: give it once per recipient, or not at all for RAND", asset.len(), to.len());
                let rpc = RpcClient::new(rpc);
                // Each asset's display decimals and symbol: an amount is typed in its asset's own
                // units (a 6-decimal token's `500` is 500 000 000 units, not RAND's 500·10^9).
                let mut units: std::collections::BTreeMap<u32, (u8, String)> = [(0, (9, "RAND".to_string()))].into();
                for a in &asset {
                    if !units.contains_key(a) {
                        units.insert(*a, wallet::asset_units(&rpc, *a).await.with_context(|| format!("resolving asset {a}'s decimals"))?);
                    }
                }
                let mut payouts = Vec::with_capacity(to.len());
                for (i, (t, a)) in to.iter().zip(&amount).enumerate() {
                    let addr = ShieldedAddress::parse(t).map_err(|e| anyhow::anyhow!("{t} is not a shielded address: {e}"))?;
                    let asset = asset.get(i).copied().unwrap_or(0);
                    payouts.push((addr, payout_units(a, asset, units[&asset].0)?, asset));
                }
                let shown = |asset: u32, n: u64| {
                    let (d, sym) = &units[&asset];
                    wallet::display_amount(n, *d, &randprotocol_client::memo_display::sanitize(sym))
                };
                let id = parse_multisig_account(&account)?;
                let now = multisig_account(&rpc, &id).await?;
                // The vault rows the chain will check (spec §5): RAND covers the base and every
                // RAND payout, each token row its own payouts. Refused here rather than after
                // every signer has signed.
                let mut want: std::collections::BTreeMap<u32, u64> = [(0, randprotocol_core::gas::BUNDLE_BASE)].into();
                for (_, a, asset) in &payouts {
                    let w = want.entry(*asset).or_insert(0);
                    *w = w.checked_add(*a).context("the payouts overflow")?;
                }
                let have = |asset: u32| -> u64 {
                    now["vault"].as_array().into_iter().flatten()
                        .find(|r| r["asset"].as_u64() == Some(asset as u64))
                        .and_then(|r| r["amount"].as_str()?.parse().ok())
                        .unwrap_or(0)
                };
                for (asset, want) in &want {
                    anyhow::ensure!(
                        have(*asset) >= *want,
                        "account {account} holds {} of asset {asset}, the payment needs {} (the RAND row also pays the {} RAND bundle base)",
                        shown(*asset, have(*asset)),
                        shown(*asset, *want),
                        format_amount(randprotocol_core::gas::BUNDLE_BASE)
                    );
                }
                let nonce = now["nonce"].as_u64().context("the node's multisig reply has no nonce")?;
                let chain_id = rpc.chain_id().await?;
                let genesis = rpc.genesis_hash().await?;
                let time = rpc.head().await?["height"].as_u64().context("head has no height")? as u32;
                let mut proposal = PayProposal::new(chain_id, &genesis, &id, nonce, time, &payouts, envelope_format(&rpc, chain_id).await?)?;
                proposal.set_units(&units)?;
                (proposal.signers, proposal.threshold) = multisig_signers(&now);
                // The note time's window: genesis `proof_window_blocks` where the chain sets it
                // (held to the bounds a genesis can carry), else TIME_WINDOW.
                let window = rpc
                    .limits()
                    .await?
                    .and_then(|l| l.proof_window_blocks)
                    .map(|w| w.clamp(randprotocol_core::ledger::MIN_PROOF_WINDOW_BLOCKS, randprotocol_core::ledger::MAX_PROOF_WINDOW_BLOCKS))
                    .unwrap_or(randprotocol_core::ledger::TIME_WINDOW);
                std::fs::write(&out, serde_json::to_string_pretty(&proposal)?).with_context(|| format!("writing {}", out.display()))?;
                let lines: Vec<String> = proposal
                    .pays
                    .iter()
                    .zip(&payouts)
                    .map(|(p, (t, _, asset))| format!("  {} of asset {asset} to {} (fingerprint {})", p.shown(), t, t.fingerprint()))
                    .collect();
                println!(
                    "prepared a payment from account {account}: {} payout(s), the {} RAND base from its RAND row\n{}\n  written to {}: {} of {} signers sign it (`multisig pay sign`), then `multisig pay submit`, within {window} blocks of height {time}",
                    payouts.len(),
                    format_amount(randprotocol_core::gas::BUNDLE_BASE),
                    lines.join("\n"),
                    out.display(),
                    proposal.threshold,
                    proposal.signers.len(),
                );
            }
            PayCmd::Sign { proposal, key, index } => {
                let kp = load_keypair(&key)?;
                let proposal = PayProposal::read(&proposal)?;
                let p = proposal.parts()?;
                // stderr, so stdout is exactly the signature line a script passes on.
                eprintln!(
                    "signing a payment from multisig account {} on chain {} (genesis {}):\n  nonce {}, note time {}",
                    proposal.account, p.chain_id, proposal.genesis, p.nonce, p.time
                );
                for (pay, text) in p.pays.iter().zip(&proposal.pays) {
                    eprintln!(
                        "  {} of asset {} to {} (fingerprint {})",
                        text.shown(),
                        pay.asset,
                        pay.recipient,
                        pay.recipient.fingerprint()
                    );
                }
                eprintln!("  plus the {} RAND bundle base from the account's RAND row\n  check every recipient before signing", format_amount(randprotocol_core::gas::BUNDLE_BASE));
                println!("{}", proposal.sign(&kp, index)?);
            }
            PayCmd::Submit { proposal, signatures, rpc, no_wait } => {
                let proposal = PayProposal::read(&proposal)?;
                let action = proposal.action(&signatures)?;
                let what = format!("payment of {} payout(s) from account {}", proposal.pays.len(), proposal.account);
                submit_multisig(rpc, proposal.chain_id, action, &what, no_wait).await?;
            }
        },
        MultisigCmd::Rotate { cmd } => match cmd {
            RotateCmd::Prepare { account, signers, threshold, out, rpc } => {
                anyhow::ensure!(!out.exists(), "{} exists: a prepared rotation is never overwritten", out.display());
                let id = parse_multisig_account(&account)?;
                let keys = parse_public_keys(&signers)?;
                let rpc = RpcClient::new(rpc);
                let now = multisig_account(&rpc, &id).await?;
                let nonce = now["nonce"].as_u64().context("the node's multisig reply has no nonce")?;
                let chain_id = rpc.chain_id().await?;
                let genesis = rpc.genesis_hash().await?;
                let mut proposal = RotateProposal::new(chain_id, &genesis, &id, nonce, &keys, threshold)?;
                (proposal.signers, proposal.threshold) = multisig_signers(&now);
                std::fs::write(&out, serde_json::to_string_pretty(&proposal)?).with_context(|| format!("writing {}", out.display()))?;
                println!(
                    "prepared a rotation of account {account} to {threshold} of {} new signers\n  written to {}: {} of {} current signers sign it (`multisig rotate sign`), then `multisig rotate submit`",
                    keys.len(),
                    out.display(),
                    proposal.threshold,
                    proposal.signers.len(),
                );
            }
            RotateCmd::Sign { proposal, key, index } => {
                let kp = load_keypair(&key)?;
                let proposal = RotateProposal::read(&proposal)?;
                let keys = proposal.new_keys()?;
                eprintln!(
                    "signing a rotation of multisig account {} on chain {} (genesis {}):\n  nonce {}, the new set {} of {}:",
                    proposal.account,
                    proposal.chain_id,
                    proposal.genesis,
                    proposal.nonce,
                    proposal.new_threshold,
                    keys.len()
                );
                for (i, k) in keys.iter().enumerate() {
                    eprintln!("  {i}: {} ({})", randprotocol_core::Address::from_public_key(k).to_base58(), &proposal.new_signers[i][..16]);
                }
                eprintln!("  check every new key with its holder before signing");
                println!("{}", proposal.sign(&kp, index)?);
            }
            RotateCmd::Submit { proposal, signatures, rpc, no_wait } => {
                let proposal = RotateProposal::read(&proposal)?;
                let action = proposal.action(&signatures)?;
                let what = format!("rotation of account {} to {} of {}", proposal.account, proposal.new_threshold, proposal.new_signers.len());
                submit_multisig(rpc, proposal.chain_id, action, &what, no_wait).await?;
            }
        },
    }
    Ok(())
}

/// The entry as the node serves it (`rand_getVesting`), refusing a chain without the section
/// and an id the register does not hold. `at_ms` asks for the schedule at another time.
async fn vesting_entry(rpc: &RpcClient, id: &[u8; 32], at_ms: Option<u64>) -> Result<serde_json::Value> {
    let v = rpc.call("rand_getVesting", serde_json::json!([hex::encode(id), at_ms])).await?;
    anyhow::ensure!(v["enabled"] != serde_json::json!(false), "this chain has no vesting section");
    anyhow::ensure!(!v.is_null(), "no vesting entry {} on this chain", hex::encode(id));
    Ok(v)
}

fn amount_field(v: &serde_json::Value, name: &str) -> Result<u64> {
    v[name].as_str().and_then(|s| s.parse().ok()).with_context(|| format!("the node's vesting reply has no {name}"))
}

/// The note a claim or a revoke pays and the envelope that opens it: `to`, no sender, the
/// amount less the base, the native asset, `time` — what `ledger::vesting` derives, which
/// `the_cli_vesting_note_is_the_note_the_ledger_derives` pins.
fn sealed_vesting_note(to: &ShieldedAddress, net: u64, time: u32, format: EnvelopeFormat) -> Result<(Note, Envelope)> {
    sealed_withdraw_note(to, net, time, format)
}

#[derive(clap::Args)]
struct StakingArgs {
    /// The validator key file: the key the register knows, and the key that signs the action.
    #[arg(long)]
    key: PathBuf,
    #[arg(long, default_value = "http://127.0.0.1:8545")]
    rpc: String,
    /// Return once the node accepts the transaction instead of waiting for it to commit.
    #[arg(long)]
    no_wait: bool,
}

/// Whether `cmd` opens a data directory's RocksDB, and so needs the open-files limit raised
/// before it does (issue #60).
///
/// #41 raised the limit only inside `node::start`, so `run` was covered and nothing else was:
/// `verify` (and `verify --repair`), `db drop-receipts-index` (and `db drop-perp-inputs`) and `init` open the same database —
/// ~1000 table files on chain 15's archives — under whatever soft limit the operator's shell has
/// (1024 on a droplet's login shell, 256 on macOS). The fleet's systemd drop-in covers the unit,
/// not a hand-run command, and a hand-run command is exactly what an operator repairing a node
/// reaches for. Every arm that calls `Storage::open` (or `Storage::drop_receipts_index`, which
/// opens the families itself) belongs here; the RPC-client and key-file commands do not.
fn opens_storage(cmd: &Cmd) -> bool {
    matches!(cmd, Cmd::Run { .. } | Cmd::Verify { .. } | Cmd::Db { .. } | Cmd::Init { .. } | Cmd::Safety { .. })
}

/// Colour in the log only for a person at a terminal (issue #143): under systemd stdout is a
/// pipe to journald, and escapes there break `grep`, log shippers and every parser downstream.
/// `NO_COLOR` turns it off anywhere (<https://no-color.org>: present and not empty).
fn log_ansi(is_terminal: bool, no_color: Option<std::ffi::OsString>) -> bool {
    is_terminal && no_color.is_none_or(|v| v.is_empty())
}

#[cfg(test)]
mod log_ansi_tests {
    use super::log_ansi;

    #[test]
    fn colour_only_at_a_terminal_and_never_under_no_color() {
        assert!(log_ansi(true, None), "a terminal with no NO_COLOR gets colour");
        assert!(!log_ansi(false, None), "a pipe (journald) gets none");
        assert!(!log_ansi(true, Some("1".into())), "NO_COLOR=1 turns it off at a terminal");
        assert!(!log_ansi(false, Some("1".into())));
        assert!(log_ansi(true, Some("".into())), "an empty NO_COLOR is unset (no-color.org)");
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    use std::io::IsTerminal;
    // `fmt()` writes to stdout, so stdout is the stream whose terminal-ness counts.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,libp2p=warn,libp2p_mdns=off".into()))
        .with_ansi(log_ansi(std::io::stdout().is_terminal(), std::env::var_os("NO_COLOR")))
        .init();
    let cli = Cli::parse();
    let test_profile_allowed = test_fri_profile_allowed(&cli);
    if opens_storage(&cli.cmd) {
        match randprotocol_node::rlimit::raise_nofile_limit() {
            Ok((soft, hard)) => tracing::debug!(soft, hard, "open-files limit"),
            Err(e) => tracing::warn!("could not raise the open-files limit: {e}"),
        }
    }
    match cli.cmd {
        Cmd::Bench { cmd: BenchCmd::Sig { iters, validators, qc_rounds } } => {
            let rows = randprotocol_node::bench::sig_bench(iters, validators, qc_rounds)?;
            print!("{}", randprotocol_node::bench::format_sig_rows(&rows, validators));
        }
        Cmd::Bench { cmd: BenchCmd::Apply { bundles, blocks, report_every, incremental_nullifier_root, fail_over_ms } } => {
            let v = randprotocol_node::bench::run(&randprotocol_node::bench::BenchArgs { bundles, blocks, report_every, incremental_nullifier_root, fail_over_ms })?;
            if !v.passed {
                std::process::exit(2);
            }
        }
        Cmd::KeygenMsauthVk { profile, out, check, print_pinned } => {
            use randprotocol_node::msauth_key;
            if let Some(p) = print_pinned {
                println!("{}", randprotocol_zkvm::executor::msauth_vk::pin(msauth_key::parse_profile(&p)?));
            } else if let Some(f) = check {
                println!("{}", msauth_key::check_file(&f)?);
            } else if let (Some(p), Some(out)) = (profile, out) {
                let profile = msauth_key::parse_profile(&p)?;
                let t0 = std::time::Instant::now();
                let (digest, bytes) = msauth_key::keygen(profile, &out)?;
                eprintln!("wrote {} in {:.1?}", out.display(), t0.elapsed());
                println!("sha256 {digest}  bytes {bytes}");
            } else {
                anyhow::bail!("keygen-msauth-vk: give --profile P --out FILE, --check FILE or --print-pinned P");
            }
        }
        Cmd::KeygenPerpVk { profile, out_dir, max_tier, engine_program_log_height, max_window_blocks, public_log_height, check, print_pinned, genesis_json } => {
            use randprotocol_node::perps_key;
            use randprotocol_zkvm::executor::perp_vk;
            let shapes = randprotocol_core::ledger::perps::canonical_state_proof_shapes(max_tier, engine_program_log_height, max_window_blocks);
            if let Some(p) = print_pinned {
                let profile = randprotocol_node::msauth_key::parse_profile(&p)?;
                for (shape, pin) in perp_vk::chain22_pins(profile) {
                    println!("{} {pin}", perp_vk::file_name(profile, &shape));
                }
            } else if let Some(f) = check {
                println!("{}", randprotocol_node::msauth_key::check_file(&f)?);
            } else if let Some(dir) = genesis_json {
                println!("{}", serde_json::to_string(&perps_key::genesis_json(randprotocol_zkvm::machine::FriProfile::Production, &shapes, &dir)?)?);
            } else if let (Some(p), Some(out)) = (profile, out_dir) {
                let profile = randprotocol_node::msauth_key::parse_profile(&p)?;
                let shapes: Vec<_> = shapes.into_iter().filter(|s| public_log_height.is_none_or(|h| s.public_log_height == h)).collect();
                anyhow::ensure!(!shapes.is_empty(), "keygen-perp-vk: no canonical shape has public height {public_log_height:?}");
                let t0 = std::time::Instant::now();
                for (name, digest, bytes) in perps_key::keygen(profile, &shapes, &out)? {
                    println!("{name} sha256 {digest} bytes {bytes}");
                }
                eprintln!("wrote {} keys into {} in {:.1?}", shapes.len(), out.display(), t0.elapsed());
            } else {
                anyhow::bail!("keygen-perp-vk: give --profile P --out-dir DIR, --check FILE, --print-pinned P or --genesis-json DIR");
            }
        }
        Cmd::Keygen { out, scheme } => {
            let kp = Keypair::generate_with(scheme);
            // Never over an existing file (VK-7): the key at `out` may be the only copy of a seed.
            KeyFile::from_keypair(&kp).write_new(&out)?;
            println!("wrote {}\naddress: {}", out.display(), kp.address());
            // A Dilithium2 key prints exactly the two lines it always did (issue #214).
            if !scheme.is_legacy() {
                println!("scheme: {scheme}");
            }
        }
        Cmd::Address { key } => {
            let kp = load_keypair(&key)?;
            let id = libp2p::identity::Keypair::ed25519_from_bytes(kp.derive_subkey(b"rand-p2p-identity"))?;
            println!("address: {}\npublic_key: {}\npeer_id: {}", kp.address(), kp.public_key().to_hex(), id.public().to_peer_id());
            if !kp.scheme().is_legacy() {
                println!("scheme: {}", kp.scheme());
            }
        }
        Cmd::Genesis {
            chain_id,
            validators,
            epoch_blocks,
            max_program_words,
            max_proof_bytes,
            max_block_bytes,
            max_call_envelope_bytes,
            max_program_public_words,
            allocs,
            out,
            faucet,
            no_confidential,
            fri_profile,
            aggregation,
            admitted_shapes,
            tokens,
            tokens_incremental_root,
            incremental_nullifier_root,
            envelope_bytes,
            vesting,
            multisig,
            aggregation_tree,
            bundle_guest,
            auth_guest,
            auth_multisig_guest,
            hardening_v6,
            gas_price,
            byte_price,
            bundle_gas_limit,
            gas_dynamic,
            max_gas_price,
            max_byte_price,
            gas_byte_load,
            staking,
            consensus_domain,
            testnet,
            binding_domain,
            proof_window_blocks,
            program_state_cell_fee,
            program_state_refuse_panics,
            program_state_reference_block_window,
            beacon_commitments,
            beacon_commit_delay_blocks,
            fees,
            perps,
        } => {
            if beacon_commit_delay_blocks.is_some() && beacon_commitments.is_empty() {
                anyhow::bail!("--beacon-commit-delay-blocks needs --beacon-commitment: it is a field of the beacon section");
            }
            if !beacon_commitments.is_empty() && program_state_reference_block_window.is_none() {
                anyhow::bail!("--beacon-commitment needs --program-state-reference-block-window: a program reads the beacon through a reference block");
            }
            let hc_bundle = match bundle_guest.as_str() {
                "v3" => ZkExecutor::hc_hidden_bundle_v3(),
                "v2" => ZkExecutor::hc_hidden_bundle_v2(),
                _ => ZkExecutor::hc_bundle(),
            };
            // Split authorisation pairs bundle guest v3 with the auth guest both ways (the node's
            // `check_build_runs_genesis` would refuse either half alone at startup; say so here,
            // before a file is written).
            match (bundle_guest.as_str(), auth_guest) {
                ("v3", false) => anyhow::bail!(
                    "--bundle-guest v3 needs --auth-guest: v3 takes nk, not the spend key, and only an auth proof \
                     pinned by the genesis hc_auth authorises its spends"
                ),
                (g, true) if g != "v3" => anyhow::bail!(
                    "--auth-guest needs --bundle-guest v3: the {g} guest does not publish the auth commitment, \
                     so no bundle on the chain could be admitted"
                ),
                _ => {}
            }
            // The gas section (spec §4.2, §4.3, §7.1): written only when `--gas-price` is given,
            // so a chain cut without it hashes byte-for-byte as before.
            let gas = gas_section(
                gas_price,
                byte_price,
                bundle_gas_limit,
                gas_dynamic.as_deref(),
                DynamicExtras { max_gas_price, max_byte_price, byte_load: gas_byte_load.as_deref() },
            )?;
            // RPL-2: the section stands on four others (`Genesis::validate` enforces it; said
            // here, by flag name, before a file is written).
            if program_state_refuse_panics && program_state_cell_fee.is_none() {
                anyhow::bail!("--program-state-refuse-panics needs --program-state-cell-fee: it is a field of the program_state section");
            }
            if program_state_reference_block_window.is_some() && program_state_cell_fee.is_none() {
                anyhow::bail!("--program-state-reference-block-window needs --program-state-cell-fee: it is a field of the program_state section");
            }
            if program_state_reference_block_window == Some(0) {
                anyhow::bail!("--program-state-reference-block-window 0 is the default (off): leave the flag out");
            }
            if program_state_cell_fee.is_some() {
                for (on, flag) in [
                    (tokens.is_some(), "--tokens"),
                    (gas_price.is_some(), "--gas-price"),
                    (hardening_v6, "--hardening-v6"),
                    (auth_guest, "--auth-guest"),
                ] {
                    if !on {
                        anyhow::bail!("--program-state-cell-fee needs {flag}: the program_state section requires the section it writes");
                    }
                }
            }
            // RPL-3: the same four (`Genesis::validate` enforces them with the rest), said here by
            // flag name before a file is written; then the section itself, read whole.
            let perps = match &perps {
                Some(path) => {
                    for (on, flag) in [
                        (tokens.is_some(), "--tokens"),
                        (gas_price.is_some(), "--gas-price"),
                        (hardening_v6, "--hardening-v6"),
                        (auth_guest, "--auth-guest"),
                    ] {
                        if !on {
                            anyhow::bail!("--perps needs {flag}: the perps section requires the section it writes");
                        }
                    }
                    let text = std::fs::read_to_string(path)
                        .with_context(|| format!("--perps: reading {}", path.display()))?;
                    let cfg = serde_json::from_str::<randprotocol_core::ledger::perps::PerpsConfig>(&text)
                        .with_context(|| format!("--perps: {} is not a valid perps config", path.display()))?;
                    Some(cfg)
                }
                None => None,
            };
            // Audit v6 TOK-1 (issue #86): the flag sets a field of the tokens section, so it
            // needs one — said here, by flag name, before a file is written.
            if tokens_incremental_root && tokens.is_none() {
                anyhow::bail!("--tokens-incremental-root needs --tokens: the flag sets `incremental_root` on the tokens section");
            }
            let mut gen = Genesis {
                chain_id,
                timestamp_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_millis() as u64,
                validators: Vec::new(),
                alloc: Vec::new(),
                faucet,
                confidential: !no_confidential,
                fri_profile,
                hc_bundle: word8_to_hex(&hc_bundle),
                // A bridged chain is cut by adding a `bridge` section to this file by hand:
                // `Genesis::build` accepts and validates one (`check_bridge`) and the node
                // persists and reloads it, but a guardian set plus a per-chain emitter table is
                // more than a flag's worth of surface and belongs with whoever holds the
                // guardian keys, not with this command.
                bridge: None,
                // The RPL `tokens` section: read from a `TokensConfig` JSON file when `--tokens`
                // is given, so `Genesis::build` can validate it (the gate: a `bridge` section
                // needs one, a listed token needs a `bridge` section); omitted entirely
                // otherwise, so a chain without the flag hashes byte-for-byte as before.
                tokens: match &tokens {
                    Some(path) => {
                        let mut cfg = serde_json::from_str::<TokensConfig>(
                            &std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
                        )
                        .with_context(|| format!("{} is not a valid tokens config", path.display()))?;
                        // Audit v6 TOK-1 (issue #86): `--tokens-incremental-root` is the file's
                        // `"incremental_root": true` from the command line; absent, the file's
                        // own word stands (and a file without the key hashes as before).
                        if tokens_incremental_root {
                            cfg.incremental_root = Some(true);
                        }
                        Some(cfg)
                    }
                    None => None,
                },
                // The consensus signing domain (audit v4): `--consensus-domain 1` from the next
                // cut on (chains 15–18 had it spliced in by the cut script, like the bridge
                // section). Omitted, this command writes chain 14's shape.
                consensus_domain,
                // An aggregating chain is cut with the section spelled out on the command
                // line (chain 9, spec §2.3): the bond, the subsidy schedule and the registered
                // shapes with their measured program digests.
                aggregation: match (&aggregation, &admitted_shapes) {
                    (Some(spec), shapes) if !shapes.is_empty() => {
                        let mut cfg = parse_aggregation_config(spec)?;
                        cfg.admitted_shapes = shapes
                            .iter()
                            .map(|s| {
                                // The literal `hc_bundle` means the guest this genesis pins
                                // (`--bundle-guest`) — the only value its aggregates may cover,
                                // so the flag cannot quietly carry a stale one.
                                let admitted = parse_admitted_shape(&s.replace(
                                    ",hc_bundle,",
                                    &format!(",{},", word8_to_hex(&hc_bundle)),
                                ))?;
                                // The half of the genesis check core cannot run (IFACE-9): the
                                // rVM must be able to build an inner verifier key for the shape,
                                // or no aggregate could ever be verified against it.
                                randprotocol_node::agg_executor::check_admitted_shape(&admitted.shape)
                                    .map_err(|e| anyhow::anyhow!("--admitted-shape {s}: {e}"))?;
                                // And the rVM's N ceiling (circuits docs/06 §3, production N ≤ 5):
                                // a `max_covers` past it would admit cover sets no aggregator
                                // can prove.
                                randprotocol_node::agg_executor::check_admitted_covers(&admitted.shape, cfg.max_covers)
                                    .map_err(|e| anyhow::anyhow!("--aggregation {spec} with --admitted-shape {s}: {e}"))?;
                                Ok(admitted)
                            })
                            .collect::<Result<Vec<_>>>()?;
                        Some(cfg)
                    }
                    (Some(spec), _) => anyhow::bail!(
                        "--aggregation {spec} needs at least one --admitted-shape (a chain that admits no shape seals nothing)"
                    ),
                    (None, _) => None,
                },
                epoch_blocks,
                max_program_words,
                max_proof_bytes,
                max_block_bytes,
                max_call_envelope_bytes,
                max_program_public_words,
                // The exact envelope size (spec 2026-09-26 §2.4): given, part of the genesis
                // hash and set here — before the `--alloc` loop below seals a single note — so
                // every alloc note comes out the declared length; omitted, `None`, byte-for-byte
                // today's shape.
                envelope_bytes,
                // The `staking` section (audit v4 STAKE-2; audit v6's `admission_by_vote`): read
                // from a `StakingConfig` JSON file when `--staking` is given, so `Genesis::build`
                // validates it; omitted entirely otherwise (chains 15–18 had theirs spliced in
                // by hand, like the `bridge` section), so a chain without the flag hashes
                // byte-for-byte as before.
                staking: match &staking {
                    Some(path) => Some(
                        serde_json::from_str::<randprotocol_core::genesis::StakingConfig>(
                            &std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
                        )
                        .with_context(|| format!("{} is not a valid staking config", path.display()))?,
                    ),
                    None => None,
                },
                // Genesis vesting: read from a `VestingConfig` JSON file when `--vesting` is given
                // (`Genesis::build` validates it); omitted entirely otherwise.
                vesting: match &vesting {
                    Some(path) => Some(read_vesting_config(path)?),
                    None => None,
                },
                // The v0.6 `hardening_v6` switch: absent unless asked for, so a genesis cut without
                // it hashes byte-for-byte as before.
                hardening_v6: hardening_v6.then_some(true),
                // Split authorisation's auth guest (`--auth-guest`, only with `--bundle-guest v3`):
                // absent otherwise, so a genesis cut without it hashes byte-for-byte as before.
                hc_auth: auth_guest.then(|| word8_to_hex(&ZkExecutor::hc_auth())),
                // The gas section: absent unless `--gas-price` is given, so a genesis cut
                // without it hashes byte-for-byte as before.
                gas,
                // The testnet marker (audit v6, STAKE-2): absent unless asked for.
                testnet: testnet.then_some(true),
                // BIND-1: absent unless asked for, so a genesis cut without it hashes
                // byte-for-byte as before.
                binding_domain,
                // Issue #118: absent unless asked for, so a genesis cut without it hashes
                // byte-for-byte as before.
                proof_window_blocks,
                // RPL-2: absent unless `--program-state-cell-fee` is given, so a genesis cut
                // without it hashes byte-for-byte as before.
                program_state: program_state_cell_fee
                    .map(|cell_fee| randprotocol_core::ledger::program_state::ProgramStateConfig { cell_fee, refuse_panics: program_state_refuse_panics, reference_block_window: program_state_reference_block_window.unwrap_or(0) }),
                // Fee feedback (`docs/fees.md` §1.3): read from a `FeesConfig` JSON file when
                // `--fees` is given, so `Genesis::build` validates it (`burn_floor` without
                // `burn_base`, `subsidy_net_of_fees` without aggregation); omitted entirely
                // otherwise, so a chain without the flag hashes byte-for-byte as before.
                fees: match &fees {
                    Some(path) => Some(
                        serde_json::from_str::<randprotocol_core::ledger::fees::FeesConfig>(
                            &std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
                        )
                        .with_context(|| format!("{} is not a valid fees config", path.display()))?,
                    ),
                    None => None,
                },
                incremental_nullifier_root: incremental_nullifier_root.then_some(true),
                // RPL-3: absent unless `--perps` is given, so a genesis cut without it hashes
                // byte-for-byte as before.
                perps,
                // Multisig accounts: read from a `MultisigConfig` JSON file when `--multisig` is
                // given (checked here against this chain id, and again by `Genesis::build`);
                // omitted entirely otherwise, so a chain without the flag hashes byte-for-byte as
                // before.
                multisig: match &multisig {
                    Some(path) => Some(read_multisig_config(path, chain_id)?),
                    None => None,
                },
                // Tree aggregation: read from a `TreeConfig` JSON file when `--aggregation-tree` is
                // given (`Genesis::build` runs `TreeConfig::check`; this build's rVM checks the pins
                // below); omitted entirely otherwise, so a chain without the flag hashes as before.
                aggregation_tree: match &aggregation_tree {
                    Some(path) => Some(
                        serde_json::from_str::<randprotocol_core::ledger::aggregation::TreeConfig>(
                            &std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
                        )
                        .with_context(|| format!("{} is not a valid aggregation_tree section", path.display()))?,
                    ),
                    None => None,
                },
                // Private multisig's auth guest (`--auth-multisig-guest`, only with `--auth-guest`):
                // this build's digest, never typed; absent otherwise, so a genesis cut without it
                // hashes byte-for-byte as before.
                hc_auth_multisig: auth_multisig_guest.then(|| word8_to_hex(&ZkExecutor::hc_auth_multisig())),
                beacon: None,
            };
            if binding_domain.is_none() && !randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS.contains(&chain_id) {
                eprintln!(
                    "warning: no --binding-domain 1: chain {chain_id} is not one of the chains cut before binding_domain \
                     ({:?}), and a wallet proves only the genesis-bound form there — no wallet will be able to transact on this \
                     chain (BIND-1, docs/deploy.md \"The next cut\")",
                    randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS
                );
            }
            for v in &validators {
                gen.validators.push(parse_genesis_validator(v)?);
            }
            if !beacon_commitments.is_empty() {
                use randprotocol_core::ledger::beacon::{BeaconCommitment, BeaconConfig, DEFAULT_COMMIT_DELAY_BLOCKS};
                let commitments = beacon_commitments
                    .iter()
                    .map(|c| {
                        let (validator, commitment) = c.split_once('=').context("--beacon-commitment must be <validator address>=<64 hex>")?;
                        Ok(BeaconCommitment { validator: validator.trim().to_string(), commitment: commitment.trim().to_string() })
                    })
                    .collect::<Result<Vec<_>>>()?;
                gen.beacon = Some(BeaconConfig { commit_delay_blocks: beacon_commit_delay_blocks.unwrap_or(DEFAULT_COMMIT_DELAY_BLOCKS), commitments });
            }
            // The format every `--alloc` note is sealed in: read off the field just set above, so
            // it is the chain's own declared envelope shape, not this command's default.
            let envelope_format = EnvelopeFormat::for_chain(gen.envelope_bytes);
            for a in &allocs {
                let (addr, amt) = a.split_once('=').context("--alloc must be rand1address=amount")?;
                let amount = parse_amount(amt)?;
                gen.alloc.push(deposit_note(addr, amount, envelope_format)?);
                println!("  alloc {} RAND to {addr}", format_amount(amount));
            }
            if gen.fri_profile == "test" {
                eprintln!(
                    "warning: fri_profile \"test\" proves about 17 bits and protects nothing; a release node refuses this genesis \
                     at init, run and verify without --allow-test-fri-profile"
                );
            }
            let executor = node::executor_for_profile(&gen.fri_profile)?;
            let state = gen.build(executor.as_ref())?;
            // The half of the tree section's check core cannot run (review m6): every pin rebuilt
            // by this build's rVM, the leaf size under its N ceiling, canonical reduce heights, a
            // fixed point past the list — the node's own startup check, so a section no node of
            // this build would start on is never written.
            if let Some(t) = &gen.aggregation_tree {
                randprotocol_node::agg_executor::check_tree_pins(executor.as_ref(), t)
                    .map_err(|e| anyhow::anyhow!("--aggregation-tree: {e}"))?;
            }
            std::fs::write(&out, gen.to_json())?;
            println!(
                "wrote {} (genesis hash {}, {} validators, {} notes, {} blocks/epoch, programs up to {} words, proofs up to {} bytes, blocks up to {} bytes, call envelopes up to {} bytes, program public input up to {} words, faucet {}, confidential {}, fri {}, hc_bundle {}, hc_auth {}{})",
                out.display(),
                state.hash(),
                state.validators.len(),
                state.notes.len(),
                state.epoch_blocks,
                state.ledger.max_program_words(),
                state.ledger.max_proof_bytes(),
                state.ledger.max_block_bytes(),
                state.ledger.max_call_envelope_bytes(),
                state.ledger.max_program_public_words(),
                if faucet { "on" } else { "off" },
                if no_confidential { "off" } else { "on" },
                state.fri_profile,
                gen.hc_bundle,
                gen.hc_auth.as_deref().unwrap_or("none"),
                // Private multisig's pin, only when set: a summary without it reads as before (and
                // says nothing of "multisig" on a chain that has none).
                gen.hc_auth_multisig.as_deref().map(|h| format!(", hc_auth_multisig {h}")).unwrap_or_default(),
            );
            println!("{}", gas_summary(state.ledger.gas()));
            if let Some(p) = state.ledger.program_state() {
                println!("program_state: cell fee {} RAND", format_amount(p.cell_fee));
            }
            if let Some(p) = state.ledger.perps() {
                let c = &p.config;
                println!(
                    "perps: {} market{}, collateral asset {}, max tier {}, at most {} blocks a proof, at most {} inputs a block, min deposit {}, engine {}, genesis root {}",
                    c.markets.len(),
                    if c.markets.len() == 1 { "" } else { "s" },
                    c.collateral_asset,
                    c.max_tier,
                    c.max_window_blocks,
                    c.max_block_inputs,
                    c.min_deposit,
                    word8_to_hex(&c.engine_hc),
                    word8_to_hex(&c.genesis_root),
                );
            }
            // Spec §3: every seeded account by the id the chain keys it by — what its signers
            // need to spend the RAND genesis put there — in id order.
            if let Some(m) = state.ledger.multisig() {
                println!("multisig: create fee {} RAND, {} account(s)", format_amount(m.create_fee), m.len());
                for (id, a) in m.iter() {
                    println!("  multisig {} {} RAND, {} of {} signers", hex::encode(id), format_amount(a.balance(0)), a.threshold, a.signers.len());
                }
            }
        }
        Cmd::AllocNote { to, amount, asset, envelope_bytes } => {
            println!("{}", serde_json::to_string_pretty(&alloc_note_cmd(&to, &amount, asset, envelope_bytes)?)?);
        }
        Cmd::Init { datadir, genesis } => {
            std::fs::create_dir_all(&datadir)?;
            let text = std::fs::read_to_string(&genesis)?;
            let g = Genesis::from_json(&text)?;
            refuse_test_fri_profile(&g.fri_profile, test_profile_allowed)?;
            let executor = node::executor_for_profile(&g.fri_profile)?;
            // Constraint set 11: a listed chain of an earlier set does not build here; refused by
            // chain id, before anything is written.
            let gs = constraint_set::build_genesis(&g, executor.as_ref()).map_err(|e| anyhow::anyhow!("{e:#}; refusing to init"))?;
            // Issue #166: a datadir marked for another constraint set, or a listed chain cut
            // under one, is refused before the genesis file or the database is written; a new
            // datadir gets its marker before its database.
            let binding = constraint_set::bind(&datadir, &gs).map_err(|e| anyhow::anyhow!("{e:#}; refusing to init"))?;
            std::fs::write(datadir.join("genesis.json"), &text)?;
            if binding == constraint_set::Binding::Unmarked {
                constraint_set::write_marker(&datadir)?;
            }
            let storage = Storage::open(&datadir)?;
            storage.init_genesis(&gs)?;
            println!("initialised {} at genesis {} (chain id {})", datadir.display(), gs.hash(), gs.chain_id);
            println!("{}", gas_summary(gs.ledger.gas()));
        }
        Cmd::Verify { datadir, mode, repair, msauth_vk, perps_key_dir } => {
            let mode: VerifyMode = mode.parse().map_err(|e: String| anyhow::anyhow!(e))?;
            let (gs, executor) = node::load_genesis(&datadir)?;
            refuse_test_fri_profile(&gs.fri_profile, test_profile_allowed)?;
            // What `run` checks first (it includes `refuse_chains_this_build_cannot_run`): a
            // genesis naming another build's guest is refused here, before any block is read, so
            // it is never reported CORRUPT and `--repair` never truncates on it.
            node::check_build_runs_genesis(&gs, &ZkExecutor::known_hc_bundles()).map_err(|e| anyhow::anyhow!("{e:#}; refusing to verify"))?;
            // Issue #166: and the datadir's own constraint set (its marker), before the database
            // is opened — a datadir of another set is neither reported CORRUPT nor repaired.
            // `verify` never writes the marker: only `init` and `run` do.
            let truncation = constraint_set::Truncation::for_binding(
                constraint_set::bind(&datadir, &gs).map_err(|e| anyhow::anyhow!("{e:#}; refusing to verify"))?,
                &datadir,
            );
            // The pinned msauth key, loaded as `run` loads it: a replay must never build it.
            randprotocol_node::msauth_key::verify_startup(&gs, msauth_vk, executor.as_ref()).map_err(|e| anyhow::anyhow!("{e:#}; refusing to verify"))?;
            // CON-601: and the pinned perps state-proof keys, loaded as `run` loads them.
            randprotocol_node::perps_key::startup(&gs, &randprotocol_node::perps_key::PerpsKeyOptions { dir: perps_key_dir }, executor.as_ref())
                .map_err(|e| anyhow::anyhow!("{e:#}; refusing to verify"))?;
            let storage = Storage::open(&datadir)?;
            let check = node::verify_store(&storage, &gs, mode, executor.as_ref())?;
            match &check.problem {
                None if check.floor > 0 => {
                    // The snapshot half (audit v6, OPS-5): the same comparison `run` makes.
                    let reloaded = node::reload_ledger(&storage, &gs, executor.as_ref())?;
                    node::snapshot_is_the_head_state(&storage.head_block()?, &reloaded)?;
                    println!(
                        "ok: {} blocks verified structurally from {} ({mode:?}); the ledger snapshot hashes to the head's state root",
                        check.head - check.floor + 1,
                        check.floor
                    )
                }
                None => println!("ok: {} blocks verified ({mode:?})", check.head + 1),
                Some(p) => {
                    println!("CORRUPT: {p}\nhead {} last good {} genesis_ok {}", check.head, check.last_good, check.genesis_ok);
                    if check.floor > 0 {
                        println!("pruned node (floor {}): history cannot be repaired locally — re-sync from the archive", check.floor);
                        std::process::exit(2);
                    }
                    if repair {
                        // The repair ignores the checkpoint: under `quick` a same-build row
                        // would skip the walk and "repair" nothing (`node::repair_mode`).
                        // On a datadir nothing binds to this build's constraint set the
                        // repair refuses instead of truncating (`constraint_set::Truncation`).
                        node::check_and_repair_chain_bound(&storage, &gs, node::repair_mode(mode), executor.as_ref(), &truncation)?;
                        println!("repaired: head is now {}", storage.head()?.height);
                    } else {
                        std::process::exit(2);
                    }
                }
            }
        }
        Cmd::Run {
            msauth_vk,
            build_msauth_key,
            perps_key_dir,
            datadir,
            key,
            listen,
            bootstrap,
            reserved_peer,
            strict_gossip,
            anonymous_tx_only,
            legacy_tx_relay,
            legacy_tx_publish,
            dandelion,
            dandelion_fluff_prob,
            dandelion_embargo_ms,
            rpc,
            validator,
            no_mdns,
            block_interval_ms,
            view_timeout_ms,
            verify_chain,
            keep_raw_proofs,
            rpc_viewing_open,
            public_rpc,
            rpc_viewing_token_file,
            min_free_disk_mb,
            prune_history,
            prover,
            prover_home,
            prover_accept_spend_key,
            prover_max_parallel,
            prover_max_queue,
            prover_cuda,
            prover_cpu,
            prover_threads,
            verify_workers,
            max_state_proof_tier,
            max_multisig_accounts,
            admission_budget_mb,
            disable_scan_leaves,
            enable_scan_leaves,
            apply_proposals_inline,
            prover_skip_memory_check,
            prover_allow_origin,
            prover_fee,
            prover_fee_address,
            gas_price,
            byte_price,
        } => {
            // The retired flag first, with or without `--prover`: a unit file that still passes
            // it fails here, loudly, rather than starting as though it were honoured (VK-4).
            if prover_accept_spend_key {
                anyhow::bail!(randprotocol_prover::service::spend_key_flag_retired("--prover-accept-spend-key"));
            }
            // ZK-5a: the datadir's genesis file, read for its profile alone, before the key is
            // read or the database opened. A datadir without one is left to `node::start_with`
            // to report as it always has.
            if let Ok(text) = std::fs::read_to_string(datadir.join("genesis.json")) {
                refuse_test_fri_profile(&Genesis::from_json(&text)?.fri_profile, test_profile_allowed)?;
            }
            // Every prover check runs, and its address is bound, before the node key is read or
            // the database opened, so a misconfigured prover (or a port in use) exits at once.
            let hosted: Option<HostedProver> = match prover {
                None => None,
                Some(addr) => Some(hosted_prover::prepare(&hosted_prover::Options {
                    addr,
                    rpc,
                    home: prover_home.unwrap_or_else(|| datadir.join("prover")),
                    max_parallel: prover_max_parallel,
                    max_queue: prover_max_queue,
                    cuda: prover_cuda,
                    cpu: prover_cpu,
                    threads: prover_threads,
                    skip_memory_check: prover_skip_memory_check,
                    allow_origins: prover_allow_origin,
                    fee: prover_fee,
                    fee_address: prover_fee_address,
                })?),
            };
            let kp = load_keypair(&key)?;
            let viewing_token = match &rpc_viewing_token_file {
                None => None,
                Some(path) => {
                    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
                    let token = text.lines().next().unwrap_or("").trim();
                    if token.len() < 32 {
                        anyhow::bail!("{}: the viewing token must be at least 32 characters on the first line", path.display());
                    }
                    Some(std::sync::Arc::<str>::from(token))
                }
            };
            let admission_budget = admission_budget_mb
                .map(|mb| usize::try_from(mb).ok().and_then(|mb| mb.checked_mul(1 << 20)).ok_or_else(|| anyhow::anyhow!("--admission-budget-mb {mb} is too large")))
                .transpose()?;
            let disable_scan_leaves = scan_leaves_refused(disable_scan_leaves, enable_scan_leaves, env!("CARGO_PKG_VERSION"));
            let rpc_options = node::RpcOptions { public_addr: public_rpc, viewing_token, admission_budget, disable_scan_leaves };
            let handle = node::start_with(NodeConfig {
                viewing_open: rpc_viewing_open,
                datadir,
                seed: *kp.seed(),
                scheme: kp.scheme(),
                listen,
                bootstrap,
                rpc_addr: rpc,
                enable_mdns: !no_mdns,
                validator,
                block_interval: Duration::from_millis(block_interval_ms),
                base_timeout: Duration::from_millis(view_timeout_ms),
                max_timeout: Duration::from_millis(view_timeout_ms * 8),
                verify: verify_chain.parse().map_err(|e: String| anyhow::anyhow!(e))?,
                keep_raw_proofs,
                min_free_disk_bytes: min_free_disk_mb << 20,
                verify_workers,
                state_proof_tier_cap: max_state_proof_tier,
                multisig_account_cap: max_multisig_accounts,
                apply_inline: apply_proposals_inline,
                prune_history,
                gas_policy: randprotocol_core::gas::GasPolicy::from_prices(gas_price, byte_price),
                msauth: randprotocol_node::msauth_key::MsauthKeyOptions { path: msauth_vk, build: build_msauth_key },
                perps_keys: randprotocol_node::perps_key::PerpsKeyOptions { dir: perps_key_dir },
            }, rpc_options, node::NetOptions {
                reserved_peers: reserved_peer,
                strict_gossip,
                anonymous_tx_only: randprotocol_node::network::anonymous_tx_only(anonymous_tx_only, legacy_tx_relay || legacy_tx_publish, env!("CARGO_PKG_VERSION")),
                legacy_tx_publish,
                dandelion: randprotocol_node::dandelion::DandelionConfig {
                    enabled: dandelion == "on",
                    fluff_prob: dandelion_fluff_prob,
                    embargo: Duration::from_millis(dandelion_embargo_ms),
                    ..Default::default()
                },
            })
            .await?;
            // The prover is served once the node's RPC is up and stops with the node; a prover
            // that exits stops the node too.
            let prover_task = match hosted {
                None => None,
                Some(hp) => match hosted_prover::start(hp).await {
                    Ok((_bound, served)) => Some(served),
                    Err(e) => {
                        handle.shutdown().await;
                        return Err(e.context("serving the prover"));
                    }
                },
            };
            hosted_prover::run(handle, prover_task, hosted_prover::shutdown_signal()).await?;
        }
        Cmd::Safety { cmd } => match cmd {
            SafetyCmd::Status { datadir } => {
                let storage = Storage::open(&datadir)?;
                let head = storage.head()?;
                let head_qc = storage.head_qc()?;
                println!("committed head: height {} hash {:?} (QC view {})", head.height, head.hash, head_qc.view);
                match storage.load_safety()? {
                    None => println!("safety state: none recorded (this node has not voted)"),
                    Some(s) => {
                        println!("view {}  last voted view {}", s.view, s.last_voted_view);
                        println!("high QC: view {} block {:?}", s.high_qc.view, s.high_qc.block_hash);
                        match s.locked_qc.view > head_qc.view {
                            true => println!("LOCKED above the head: view {} block {:?}", s.locked_qc.view, s.locked_qc.block_hash),
                            false => println!("lock: at or under the committed head (view {})", s.locked_qc.view),
                        }
                        println!("votes remembered above the head: {}", s.voted.len());
                    }
                }
                println!("certified blocks persisted above the head: {}", storage.pending_blocks()?.len());
                match storage.safety_halt()? {
                    None => println!("safety halt: none"),
                    Some(h) => println!(
                        "SAFETY HALT recorded at {} ms, height {}: committed head {:?}; a three-chain tried to commit {:?}, which does not descend from it",
                        h.at_ms, h.height, h.committed, h.attempted
                    ),
                }
            }
            SafetyCmd::ClearHalt { datadir, i_have_compared_this_node_with_the_fleet } => {
                let storage = Storage::open(&datadir)?;
                let Some(h) = storage.safety_halt()? else {
                    println!("no safety halt is recorded in {}", datadir.display());
                    return Ok(());
                };
                println!(
                    "recorded at {} ms, height {}: committed head {:?}; a three-chain tried to commit {:?}, which does not descend from it",
                    h.at_ms, h.height, h.committed, h.attempted
                );
                if !i_have_compared_this_node_with_the_fleet {
                    anyhow::bail!(
                        "not cleared. Compare this node's committed head with the fleet's (rand_status on two other validators); \
                         if it differs, re-sync this node from an archive instead. Then pass --i-have-compared-this-node-with-the-fleet"
                    );
                }
                storage.clear_safety_halt()?;
                println!("cleared: the node will start again");
            }
            SafetyCmd::ReleaseLock { datadir, i_give_up_this_validators_lock } => {
                let storage = Storage::open(&datadir)?;
                let head_qc = storage.head_qc()?;
                let Some(s) = storage.load_safety()?.filter(|s| s.locked_qc.view > head_qc.view) else {
                    println!("no lock above the committed head (QC view {}) in {}: nothing to release", head_qc.view, datadir.display());
                    return Ok(());
                };
                println!(
                    "this validator is locked on block {:?} (view {}), above its committed head (QC view {}).",
                    s.locked_qc.block_hash, s.locked_qc.view, head_qc.view
                );
                println!(
                    "The lock is its promise not to vote for a branch that does not extend that block. Releasing it gives the \
                     promise up: if the block was certified and other validators still hold it, this validator's next vote can \
                     help certify a conflicting branch. Release only when no peer can serve the block and no proposal has \
                     outranked the lock, and never on more than one validator at a time."
                );
                if !i_give_up_this_validators_lock {
                    anyhow::bail!("not released. Pass --i-give-up-this-validators-lock to write it");
                }
                match storage.release_lock()? {
                    Some(was) => println!("released: the lock (view {}) is lowered to the committed head's certificate (view {})", was.view, head_qc.view),
                    None => println!("nothing to release"),
                }
            }
        },
        Cmd::Db { cmd: DbCmd::DropReceiptsIndex { datadir } } => {
            let dropped = Storage::drop_receipts_index(&datadir)?;
            let db = datadir.join("db");
            match dropped.family {
                true => println!("dropped column family receipts_by_program from {}", db.display()),
                false => println!("no receipts_by_program column family in {}", db.display()),
            }
            match dropped.marker {
                true => println!("deleted meta key receipts_by_program_built"),
                false => println!("no meta key receipts_by_program_built"),
            }
            println!("a pre-v0.3 build can open this database; a v0.3 start rebuilds the index");
        }
        Cmd::Db { cmd: DbCmd::DropPerpInputs { datadir } } => {
            let db = datadir.join("db");
            match Storage::drop_perp_inputs(&datadir)? {
                true => println!("dropped column family perp_inputs from {}", db.display()),
                false => println!("no perp_inputs column family in {}", db.display()),
            }
            println!("a build from before RPL-3 can open this database; a later start re-creates the family, empty");
        }
        Cmd::Db { cmd: DbCmd::RestoreMultisigBlob { datadir } } => {
            let db = datadir.join("db");
            let r = Storage::restore_multisig_blob(&datadir)?;
            match r.accounts {
                Some(n) => println!("wrote the multisig register ({n} accounts) back as one blob in {}", db.display()),
                None => println!("no row-layout multisig register in {}", db.display()),
            }
            match r.family {
                true => println!("dropped column family multisig_accounts"),
                false => println!("no multisig_accounts column family"),
            }
            println!("v0.8.0 can open this database; a later start of this build splits the register into rows again");
        }
        Cmd::Status { rpc } => {
            let v = RpcClient::new(rpc).status().await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::PqLegacyKeys { rpc, json } => {
            let v = RpcClient::new(rpc).call("rand_getPqLegacyKeys", serde_json::json!([])).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                let r: randprotocol_core::pq_policy::LegacyKeyReport = serde_json::from_value(v)?;
                print!("{}", pq_legacy_keys_text(&r));
            }
        }
        Cmd::Register { key, payout, rpc, v2 } => {
            let kp = load_keypair(&key)?;
            let client = RpcClient::new(rpc);
            let chain_id = client.chain_id().await?;
            let payout = ShieldedAddress::parse(&payout)
                .map_err(|e| anyhow::anyhow!("{payout} is not a shielded address: {e}"))?;
            // BIND-1: on a chain whose genesis sets `binding_domain: 1` the registration is the
            // genesis-bound (v2) message whether or not `--v2` was asked for; the chain-id-only
            // message registers nothing there.
            let domain = client.binding_domain(chain_id).await?;
            let message = match v2 {
                true => registration_message_v2(&client.genesis_hash().await?, chain_id, &kp.address(), &payout),
                false => domain.registration_message(chain_id, &kp.address(), &payout),
            };
            let signature = kp.sign(message.as_bytes());
            let registration = Registration { public_key: kp.public_key().clone(), payout, signature };
            println!(
                "validator {} on chain {chain_id}\nregistration: {}",
                kp.address(),
                hex::encode(registration.encode())
            );
        }
        Cmd::Unbond { amount, staking } => {
            let kp = load_keypair(&staking.key)?;
            let amount = parse_amount(&amount)?;
            let rpc = RpcClient::new(staking.rpc.clone());
            let chain_id = rpc.chain_id().await?;
            let (nonce, _) = register_row(&rpc, &kp.address()).await?;
            let domain = rpc.binding_domain(chain_id).await?;
            let signature = kp.sign(domain.unbond_message(chain_id, &kp.address(), amount, nonce).as_bytes());
            let action = randprotocol_core::Action::Unbond { validator: kp.address(), amount, nonce, signature };
            submit_staking(&staking, chain_id, action, &format!("unbond of {} RAND", format_amount(amount))).await?;
        }
        Cmd::Withdraw { amount, staking } => {
            let kp = load_keypair(&staking.key)?;
            let amount = parse_amount(&amount)?;
            let base = randprotocol_core::gas::BUNDLE_BASE;
            anyhow::ensure!(
                amount > base,
                "a withdraw pays the {} RAND bundle base out of its amount, so {} RAND buys no note",
                format_amount(base),
                format_amount(amount)
            );
            let rpc = RpcClient::new(staking.rpc.clone());
            let chain_id = rpc.chain_id().await?;
            let (nonce, payout) = register_row(&rpc, &kp.address()).await?;
            // The chain computes the deposit note itself, from the register's payout address, the
            // amount less the base, the blinding below and this `time` — the head height, which
            // the signature binds. The envelope only the payee can open is sealed against that
            // same note here, which is why the note cannot be bound to the height that ends up
            // applying the transaction: that height does not exist yet. Admission takes any
            // `time` within the window (256 blocks), so the head is simply the freshest one.
            let time = rpc.head().await?["height"].as_u64().context("head has no height")? as u32;
            let (note, envelope) = sealed_withdraw_note(&payout, amount - base, time, envelope_format(&rpc, chain_id).await?)?;
            let domain = rpc.binding_domain(chain_id).await?;
            let signature = kp
                .sign(domain.withdraw_message(chain_id, &kp.address(), amount, nonce, time, &note.r, &envelope).as_bytes());
            let action = randprotocol_core::Action::Withdraw {
                validator: kp.address(),
                amount,
                nonce,
                time,
                r: note.r,
                envelope,
                signature,
            };
            println!(
                "withdrawing {} RAND: a note worth {} RAND to {}, the {} RAND base to the block's proposer\n  note blinding r {} at time {time}",
                format_amount(amount),
                format_amount(amount - base),
                payout,
                format_amount(base),
                word8_to_hex(&note.r)
            );
            submit_staking(&staking, chain_id, action, &format!("withdraw of {} RAND", format_amount(amount))).await?;
        }
        Cmd::Admit { cmd } => match cmd {
            AdmitCmd::Sign { candidate, key, genesis_hash, ceiling } => {
                let candidate = parse_candidate(&candidate)?;
                let kp = load_keypair(&key)?;
                let genesis = randprotocol_core::Hash::from_hex(&genesis_hash)
                    .map_err(|e| anyhow::anyhow!("--genesis-hash: {e}"))?;
                let ceiling = ceiling.map(|c| parse_amount(&c).with_context(|| format!("--ceiling {c} is not an amount in RAND"))).transpose()?;
                match ceiling {
                    None => eprintln!("validator {} votes to admit {} on the chain of genesis {genesis}", kp.address(), candidate.address()),
                    Some(c) => eprintln!(
                        "validator {} votes to raise {}'s stake ceiling to {} RAND on the chain of genesis {genesis}",
                        kp.address(),
                        candidate.address(),
                        format_amount(c)
                    ),
                }
                println!("{}", admit_vote_line_for(&kp, &genesis, &candidate, ceiling));
            }
            AdmitCmd::Submit { candidate, signatures, rpc, no_wait, ceiling } => {
                let candidate = parse_candidate(&candidate)?;
                let ceiling = ceiling.map(|c| parse_amount(&c).with_context(|| format!("--ceiling {c} is not an amount in RAND"))).transpose()?;
                let client = RpcClient::new(rpc);
                let chain_id = client.chain_id().await?;
                let genesis = client.genesis_hash().await?;
                let action = admit_action_for(&genesis, &candidate, &signatures, ceiling)?;
                let tx = randprotocol_core::Transaction { chain_id, bundle: None, action };
                let hash = client.send_transaction(&tx).await?;
                let what = match ceiling {
                    None => format!("admission of {} by {} vote(s)", candidate.address(), signatures.len()),
                    Some(c) => format!("stake ceiling {} RAND for {} by {} vote(s)", format_amount(c), candidate.address(), signatures.len()),
                };
                if no_wait {
                    println!("submitted {what} {hash}");
                } else {
                    let receipt = client.wait_for_transaction(&hash, wallet::COMMIT_TIMEOUT).await?;
                    println!("submitted {what} {hash}\n  committed in block {}", receipt.height);
                }
            }
        },
        Cmd::Price { cmd } => match cmd {
            PriceCmd::Status { rpc } => {
                let client = RpcClient::new(rpc);
                let p = client.call("rand_getRandPrice", serde_json::json!([])).await?;
                if p.is_null() {
                    println!("no voted price (a chain without fees.usd_subsidy, or none set yet); the next update's nonce is 1 where the section exists");
                } else {
                    let micros = randprotocol_client::amount_field(&p["price_micros_per_rand"]).context("rand_getRandPrice has no price")?;
                    let nonce = p["nonce"].as_u64().context("rand_getRandPrice has no nonce")?;
                    println!(
                        "price ${} per RAND ({micros} µ$), set at height {}, nonce {nonce}; {} for the next block (max age {} blocks); next update's nonce {}",
                        format_usd_micros(micros),
                        p["set_at_height"],
                        if p["fresh"].as_bool() == Some(true) { "fresh" } else { "stale" },
                        p["max_age_blocks"],
                        nonce + 1
                    );
                }
            }
            PriceCmd::Sign { price, nonce, key, genesis_hash } => {
                let micros = parse_usd_micros(&price)?;
                let kp = load_keypair(&key)?;
                let genesis = randprotocol_core::Hash::from_hex(&genesis_hash).map_err(|e| anyhow::anyhow!("--genesis-hash: {e}"))?;
                eprintln!("validator {} votes the RAND price to ${} at nonce {nonce} on the chain of genesis {genesis}", kp.address(), format_usd_micros(micros));
                println!("{}", price_vote_line(&kp, &genesis, micros, nonce));
            }
            PriceCmd::Submit { price, nonce, signatures, rpc, no_wait } => {
                let micros = parse_usd_micros(&price)?;
                let client = RpcClient::new(rpc);
                let chain_id = client.chain_id().await?;
                let genesis = client.genesis_hash().await?;
                let current = client.call("rand_getRandPrice", serde_json::json!([])).await?;
                let expected = current["nonce"].as_u64().map_or(1, |n| n + 1);
                anyhow::ensure!(nonce == expected, "--nonce {nonce}: the node's next price update is nonce {expected}");
                let lines = vote_lines(&signatures)?;
                let action = price_action(&genesis, micros, nonce, &lines)?;
                let tx = randprotocol_core::Transaction { chain_id, bundle: None, action };
                let hash = client.send_transaction(&tx).await?;
                let what = format!("RAND price ${} at nonce {nonce} by {} vote(s)", format_usd_micros(micros), lines.len());
                if no_wait {
                    println!("submitted {what} {hash}");
                } else {
                    let receipt = client.wait_for_transaction(&hash, wallet::COMMIT_TIMEOUT).await?;
                    println!("submitted {what} {hash}\n  committed in block {}", receipt.height);
                }
            }
        },
        Cmd::Beacon { cmd } => beacon_cmd(cmd).await?,
        Cmd::BridgeGov { cmd } => bridge_gov(cmd).await?,
        Cmd::Multisig { cmd } => multisig_cmd(cmd).await?,
        Cmd::Vesting { cmd } => match cmd {
            VestingCmd::Status { entry, rpc } => {
                let v = vesting_entry(&RpcClient::new(rpc), &parse_entry_id(&entry)?, None).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            VestingCmd::Claim { entry, to, amount, all, staking } => {
                use randprotocol_core::types::actions::claim_vested_message;
                let kp = load_keypair(&staking.key)?;
                let id = parse_entry_id(&entry)?;
                // Any KEM scheme's address (issue #217): the ledger admits a `rand2…`/`rand3…`
                // claim recipient only from the KEM activation height.
                let to = ShieldedAddress::parse_any(&to).map_err(|e| anyhow::anyhow!("{to} is not a shielded address: {e}"))?;
                let rpc = RpcClient::new(staking.rpc.clone());
                let v = vesting_entry(&rpc, &id, None).await?;
                let claimable = amount_field(&v, "claimable_now")?;
                let amount = match (amount, all) {
                    (Some(a), _) => parse_amount(&a)?,
                    (None, _) => claimable,
                };
                let base = randprotocol_core::gas::BUNDLE_BASE;
                anyhow::ensure!(
                    amount > base,
                    "a claim pays the {} RAND bundle base out of its amount, so {} RAND buys no note",
                    format_amount(base),
                    format_amount(amount)
                );
                anyhow::ensure!(
                    amount <= claimable,
                    "only {} RAND is claimable now, not {} RAND",
                    format_amount(claimable),
                    format_amount(amount)
                );
                let nonce = v["nonce"].as_u64().context("the node's vesting reply has no nonce")?;
                let chain_id = rpc.chain_id().await?;
                let genesis = rpc.genesis_hash().await?;
                let time = rpc.head().await?["height"].as_u64().context("head has no height")? as u32;
                let (note, envelope) = sealed_vesting_note(&to, amount - base, time, envelope_format(&rpc, chain_id).await?)?;
                let signature = kp.sign(
                    claim_vested_message(&genesis, chain_id, &id, amount, nonce, &to, time, &note.r, &envelope).as_bytes(),
                );
                println!(
                    "claiming {} RAND from entry {entry}: a note worth {} RAND to {to}, the {} RAND base to the block's proposer",
                    format_amount(amount),
                    format_amount(amount - base),
                    format_amount(base)
                );
                let action = randprotocol_core::Action::ClaimVested { entry: id, amount, nonce, to, time, r: note.r, envelope, signature };
                submit_staking(&staking, chain_id, action, &format!("claim of {} RAND", format_amount(amount))).await?;
            }
            VestingCmd::Revoke { cmd } => match cmd {
                RevokeCmd::Prepare { entry, margin_secs, out, rpc } => {
                    anyhow::ensure!(!out.exists(), "{} exists: a prepared revoke is never overwritten", out.display());
                    let id = parse_entry_id(&entry)?;
                    let rpc = RpcClient::new(rpc);
                    let now = vesting_entry(&rpc, &id, None).await?;
                    anyhow::ensure!(now["revocable"] == serde_json::json!(true), "entry {entry} has no revoker: it is irrevocable");
                    // A revoke pays the entry's treasury and no other address (STAKE-3): there
                    // is nothing to choose, so there is no `--to`.
                    let treasury = now["treasury"].as_str().context("the node's vesting reply has no treasury")?;
                    let to = ShieldedAddress::parse(treasury).map_err(|e| anyhow::anyhow!("the entry's treasury {treasury}: {e}"))?;
                    let base = randprotocol_core::gas::BUNDLE_BASE;
                    // Revoked already: the schedule has stopped, so what is left for the
                    // treasury is fixed — sweep it exactly, no margin (STAKE-4).
                    let revoked = !now["revoked_at"].is_null();
                    let unvested = if revoked {
                        let left = amount_field(&now, "unvested_now")?;
                        anyhow::ensure!(left > base, "entry {entry} is revoked and nothing above the {} RAND base is left to sweep ({} RAND)", format_amount(base), format_amount(left));
                        left
                    } else {
                        let head_ms = now["as_of_ms"].as_u64().context("the node's vesting reply has no as_of_ms")?;
                        let at = head_ms.saturating_add(margin_secs.saturating_mul(1_000));
                        let unvested = amount_field(&vesting_entry(&rpc, &id, Some(at)).await?, "unvested_now")?;
                        anyhow::ensure!(unvested > base, "nothing left to revoke: {} RAND unvested {margin_secs} s from now", format_amount(unvested));
                        unvested
                    };
                    let nonce = now["revoke_nonce"].as_u64().context("the node's vesting reply has no revoke_nonce")?;
                    let chain_id = rpc.chain_id().await?;
                    let genesis = rpc.genesis_hash().await?;
                    let time = rpc.head().await?["height"].as_u64().context("head has no height")? as u32;
                    let mut proposal =
                        RevokeProposal::new(chain_id, &genesis, &id, unvested, nonce, &to, time, envelope_format(&rpc, chain_id).await?)?;
                    proposal.revokers = now["revokers"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                        .unwrap_or_default();
                    proposal.threshold = now["threshold"].as_u64().unwrap_or(0) as u8;
                    std::fs::write(&out, serde_json::to_string_pretty(&proposal)?).with_context(|| format!("writing {}", out.display()))?;
                    println!(
                        "prepared the {} of entry {entry}: {} RAND to the treasury {}{}\n  written to {}: {} of {} revokers sign it (`vesting revoke sign`), then `vesting revoke submit`, within 256 blocks of height {time}",
                        if revoked { "sweep" } else { "revoke" },
                        format_amount(unvested),
                        to.fingerprint(),
                        if revoked { String::new() } else { format!(" (unvested {margin_secs} s from now; whatever the margin leaves is swept by preparing again once it lands)") },
                        out.display(),
                        proposal.threshold,
                        proposal.revokers.len(),
                    );
                }
                RevokeCmd::Sign { proposal, key, index } => {
                    let kp = load_keypair(&key)?;
                    let proposal = RevokeProposal::read(&proposal)?;
                    let p = proposal.parts()?;
                    // stderr, so stdout is exactly the signature line a script passes on.
                    eprintln!(
                        "signing the revoke of entry {} on chain {} (genesis {}):\n  {} RAND unvested, nonce {}, note time {}\n  paid to {} (fingerprint {})\n  check that address against the entry's `treasury` in the genesis file",
                        proposal.entry,
                        p.chain_id,
                        proposal.genesis,
                        format_amount(p.unvested),
                        p.nonce,
                        p.time,
                        proposal.to,
                        p.to.fingerprint(),
                    );
                    println!("{}", proposal.sign(&kp, index)?);
                }
                RevokeCmd::Submit { proposal, signatures, rpc, no_wait } => {
                    let proposal = RevokeProposal::read(&proposal)?;
                    let action = proposal.action(&signatures)?;
                    let rpc = RpcClient::new(rpc);
                    let chain_id = rpc.chain_id().await?;
                    anyhow::ensure!(chain_id == proposal.chain_id, "the revoke was prepared for chain {}, this node serves chain {chain_id}", proposal.chain_id);
                    let unvested = proposal.parts()?.unvested;
                    let tx = randprotocol_core::Transaction { chain_id, bundle: None, action };
                    let hash = rpc.send_transaction(&tx).await?;
                    let what = format!("revoke of {} RAND", format_amount(unvested));
                    if no_wait {
                        println!("submitted {what} {hash}");
                    } else {
                        let receipt = rpc.wait_for_transaction(&hash, wallet::COMMIT_TIMEOUT).await?;
                        println!("submitted {what} {hash}\n  committed in block {}", receipt.height);
                    }
                }
            },
            VestingCmd::Bond { entry, validator, amount, registration, staking } => {
                use randprotocol_core::types::actions::{bond_vested_message, Registration};
                let kp = load_keypair(&staking.key)?;
                let id = parse_entry_id(&entry)?;
                let validator = randprotocol_core::Address::from_base58(&validator)
                    .map_err(|e| anyhow::anyhow!("{validator} is not a validator address: {e}"))?;
                let amount = parse_amount(&amount)?;
                let registration = match registration {
                    Some(h) => Some(
                        Registration::decode(&hex::decode(&h).context("--registration is hex")?)
                            .map_err(|e| anyhow::anyhow!("--registration: {e}"))?,
                    ),
                    None => None,
                };
                let rpc = RpcClient::new(staking.rpc.clone());
                let v = vesting_entry(&rpc, &id, None).await?;
                anyhow::ensure!(v["revocable"] == serde_json::json!(false), "a revocable entry cannot bond");
                let nonce = v["nonce"].as_u64().context("the node's vesting reply has no nonce")?;
                let chain_id = rpc.chain_id().await?;
                let genesis = rpc.genesis_hash().await?;
                let signature =
                    kp.sign(bond_vested_message(&genesis, chain_id, &id, &validator, amount, nonce, registration.as_ref()).as_bytes());
                let action = randprotocol_core::Action::BondVested { entry: id, validator, amount, registration, nonce, signature };
                submit_staking(&staking, chain_id, action, &format!("bond of {} locked RAND to {validator}", format_amount(amount))).await?;
            }
            VestingCmd::Unbond { entry, amount, staking } => {
                use randprotocol_core::types::actions::unbond_vested_message;
                let kp = load_keypair(&staking.key)?;
                let id = parse_entry_id(&entry)?;
                let amount = parse_amount(&amount)?;
                let rpc = RpcClient::new(staking.rpc.clone());
                let v = vesting_entry(&rpc, &id, None).await?;
                let nonce = v["nonce"].as_u64().context("the node's vesting reply has no nonce")?;
                let chain_id = rpc.chain_id().await?;
                let genesis = rpc.genesis_hash().await?;
                let signature = kp.sign(unbond_vested_message(&genesis, chain_id, &id, amount, nonce).as_bytes());
                let action = randprotocol_core::Action::UnbondVested { entry: id, amount, nonce, signature };
                submit_staking(&staking, chain_id, action, &format!("unbond of {} locked RAND", format_amount(amount))).await?;
            }
        },
        Cmd::Aggregator { cmd } => match cmd {
            AggregatorCmd::Register { key, bond, payout, rpc } => {
                let kp = load_keypair(&key)?;
                let rpc = RpcClient::new(rpc);
                let chain_id = rpc.chain_id().await?;
                let payout = ShieldedAddress::parse(&payout)
                    .map_err(|e| anyhow::anyhow!("{payout} is not a shielded address: {e}"))?;
                let domain = rpc.binding_domain(chain_id).await?;
                let signature = kp.sign(domain.aggregator_register_message(chain_id, &kp.address(), &payout).as_bytes());
                let registration = AggregatorRegistration { public_key: kp.public_key().clone(), payout, signature };
                println!(
                    "aggregator {} on chain {chain_id}\nregistration: {}\n  bond {} RAND rides through the wallet's `submit` as the register bundle's burn",
                    kp.address(),
                    hex::encode(bincode::serialize(&registration).expect("a registration serialises")),
                    bond
                );
            }
            AggregatorCmd::Unbond { staking } => {
                let kp = load_keypair(&staking.key)?;
                let rpc = RpcClient::new(staking.rpc.clone());
                let chain_id = rpc.chain_id().await?;
                let nonce = aggregator_row(&rpc, &kp.address()).await?.0;
                let domain = rpc.binding_domain(chain_id).await?;
                let signature = kp.sign(domain.aggregator_unbond_message(chain_id, &kp.address(), nonce).as_bytes());
                let action = randprotocol_core::Action::UnbondAggregator { aggregator: kp.address(), nonce, signature };
                submit_staking(&staking, chain_id, action, "aggregator unbond").await?;
            }
            AggregatorCmd::Withdraw { staking } => {
                let kp = load_keypair(&staking.key)?;
                let rpc = RpcClient::new(staking.rpc.clone());
                let chain_id = rpc.chain_id().await?;
                let (nonce, payout, _) = aggregator_row(&rpc, &kp.address()).await?;
                // The note is the bond less the base, derived by the chain from the register —
                // the amount itself is not in the action, exactly like the aggregate's payout.
                let bond = aggregator_row(&rpc, &kp.address()).await?.2;
                let base = randprotocol_core::gas::BUNDLE_BASE;
                anyhow::ensure!(bond > base, "the bond does not cover the bundle base");
                let time = rpc.head().await?["height"].as_u64().context("head has no height")? as u32;
                let (note, envelope) = sealed_withdraw_note(&payout, bond - base, time, envelope_format(&rpc, chain_id).await?)?;
                let domain = rpc.binding_domain(chain_id).await?;
                let signature = kp.sign(
                    domain.aggregator_withdraw_message(chain_id, &kp.address(), nonce, time, &note.r, &envelope).as_bytes(),
                );
                let action = randprotocol_core::Action::WithdrawAggregator {
                    aggregator: kp.address(),
                    nonce,
                    time,
                    r: note.r,
                    envelope,
                    signature,
                };
                submit_staking(&staking, chain_id, action, "aggregator withdraw").await?;
            }
        },
        Cmd::Aggregate { key, rpc, watch, interval_secs, no_wait, watch_max_failures, layout } => {
            let cfg = DaemonConfig { watch, interval: Duration::from_secs(interval_secs), no_wait, max_failures: watch_max_failures, tree: None };
            aggregate_daemon(&key, &rpc, cfg, layout).await?;
        }
    }
    let _ = UNITS_PER_RAND;
    Ok(())
}

/// What the aggregate daemon asks of its node: one JSON-RPC call. A trait so a test can stand in
/// for the node — and move the chain on while the prover runs, which is the whole of IFACE-8.
trait AggregateNode {
    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value>;
    /// The chain's note-envelope format (`rand_getLimits.envelope_bytes`, v0.5.10): the payout
    /// note is sealed in it, or a memo-format chain refuses the aggregate's envelope. `chain_id` is
    /// the transaction's own (issue #64).
    async fn envelope_format(&self, chain_id: u64) -> Result<EnvelopeFormat>;
    /// The chain's fee rules (`rand_getLimits.fee_rules`, the genesis `fees` section): under
    /// `subsidy_net_of_fees` the payout is netted by the ledger's own rule, or it is sealed at an
    /// amount the ledger never pays. Read through the same cached limits as `envelope_format`
    /// (`RpcClient::fee_rules`, issue #132), so a pass costs no round trip for a value fixed at
    /// genesis, and a node that predates the method or the field reads as the default rules.
    async fn fee_rules(&self) -> Result<randprotocol_core::ledger::FeesConfig>;
    /// The chain's binding domain for `chain_id` (BIND-1, `RpcClient::binding_domain`): what
    /// the aggregate binding the proof commits to and the signing hash carry.
    async fn binding_domain(&self, chain_id: u64) -> Result<randprotocol_core::BindingDomain>;
    /// Submit a signed transaction (`rand_sendTransaction`); its hash.
    async fn send_transaction(&self, tx: &randprotocol_core::Transaction) -> Result<randprotocol_core::Hash>;
    /// Where `hash` stands (`rand_getTransactionStatus`): committed at a height, pending,
    /// rejected with the node's reason, or unknown — evicted from the pool.
    async fn transaction_state(&self, hash: &randprotocol_core::Hash) -> Result<TxState>;
}

/// One transaction's standing, as `rand_getTransactionStatus` reports it — what the aggregate
/// daemon's wait reads to tell a commit from an eviction it must re-seal after.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TxState {
    Committed(u64),
    Pending,
    Rejected(String),
    Unknown,
}

impl TxState {
    fn of(status: &serde_json::Value) -> TxState {
        match status["status"].as_str() {
            Some("committed") => TxState::Committed(status["height"].as_u64().unwrap_or(0)),
            Some("pending") => TxState::Pending,
            Some("rejected") => TxState::Rejected(status["reason"].as_str().unwrap_or("refused").to_string()),
            _ => TxState::Unknown,
        }
    }
}

impl AggregateNode for RpcClient {
    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        RpcClient::call(self, method, params).await
    }
    async fn envelope_format(&self, chain_id: u64) -> Result<EnvelopeFormat> {
        envelope_format(self, chain_id).await
    }
    async fn fee_rules(&self) -> Result<randprotocol_core::ledger::FeesConfig> {
        RpcClient::fee_rules(self).await
    }
    async fn binding_domain(&self, chain_id: u64) -> Result<randprotocol_core::BindingDomain> {
        // `require_binding_domain`'s refusal, typed: the node's genesis has no `binding_domain`
        // on a chain cut after them, which no retry cures. A failed read of the claim stays an
        // ordinary (retryable) error; the client's own check below reads the same cached limits.
        if !randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS.contains(&chain_id) && self.claimed_binding_domain().await? == 0 {
            return Err(StopError::NoBindingDomain { chain_id }.into());
        }
        RpcClient::binding_domain(self, chain_id).await
    }
    async fn send_transaction(&self, tx: &randprotocol_core::Transaction) -> Result<randprotocol_core::Hash> {
        RpcClient::send_transaction(self, tx).await
    }
    async fn transaction_state(&self, hash: &randprotocol_core::Hash) -> Result<TxState> {
        let reply = RpcClient::call(self, "rand_getTransactionStatus", serde_json::json!([[hash.to_hex()]])).await?;
        Ok(reply.as_array().and_then(|a| a.first()).map(TxState::of).unwrap_or(TxState::Unknown))
    }
}

/// The aggregate daemon's stop class: the errors no retry can cure, which end a `--watch` loop on
/// the pass they occur in. Every other pass error — an RPC failure or a malformed reply, a key not
/// yet in the register ([`NotRegistered`]: a pending `register` commits by itself), the register
/// nonce moving while proving (the pass is abandoned), a failed prove, a refusal at the mempool or
/// a commit that does not arrive in time — is retried on the interval, up to
/// `--watch-max-failures` in a row. A bad key file needs no variant: it is read once, before the
/// first pass, and is the command's error. Raised as the root of an `anyhow` chain and found by
/// [`stop_reason`], so context added on the way up does not hide it.
#[derive(Debug, thiserror::Error)]
enum StopError {
    /// The node now serves another chain than the one the daemon started on (a chain restart
    /// behind the same RPC): every signature and binding this daemon makes is for the old chain,
    /// and the key must be registered on the new one.
    #[error("the node now serves chain {got}, not chain {expected} this daemon started on; restart it against the right node")]
    ChainIdMismatch { expected: u64, got: u64 },
    /// The node reports no `binding_domain` for a chain cut after `binding_domain` existed
    /// (`RpcClient::require_binding_domain`, BIND-1): this daemon signs only genesis-bound
    /// aggregates there, which that chain refuses, and a node's genesis cannot change while the
    /// daemon runs. The text is the client's (`require_binding_domain` returns an untyped error, so
    /// it cannot be mapped), advice included.
    #[error(
        "this node reports no binding_domain for chain {chain_id}, and chain {chain_id} is not one of the chains cut before it \
         ({:?}): this daemon signs only genesis-bound aggregates there (BIND-1), which a chain without binding_domain \
         refuses. Cut the genesis with `rand-node genesis --binding-domain 1`, or use a node on a build that serves \
         rand_getLimits.binding_domain",
        randprotocol_client::CHAIN_ID_BINDING_CHAIN_IDS
    )]
    NoBindingDomain { chain_id: u64 },
}

/// This key has no row in the aggregator register — never registered, its bond withdrawn, or a
/// `register` submitted but not yet committed. A retryable error in the daemon (the last cures
/// itself), bounded by `--watch-max-failures`; the command's error, with this text, everywhere
/// else (one-shot `aggregate`, `aggregator unbond`/`withdraw`).
#[derive(Debug, thiserror::Error)]
#[error("{address} is not in the aggregator register; register it first (`rand-node aggregator register`)")]
struct NotRegistered {
    address: String,
}

/// The [`StopError`] anywhere in `err`'s chain, if there is one; `None` is a retryable error.
fn stop_reason(err: &anyhow::Error) -> Option<&StopError> {
    err.chain().find_map(|e| e.downcast_ref::<StopError>())
}

/// The aggregator register row for `me`: nonce, payout and bond, from `rand_getAggregators`.
async fn aggregator_row(rpc: &impl AggregateNode, me: &randprotocol_core::Address) -> Result<(u64, ShieldedAddress, u64)> {
    let rows = rpc.call("rand_getAggregators", serde_json::json!([])).await?;
    let want = me.to_base58();
    let row = rows
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["address"].as_str() == Some(want.as_str())))
        .ok_or_else(|| NotRegistered { address: want.clone() })?;
    let nonce = row["nonce"].as_u64().context("the node's getAggregators reply has no nonce")?;
    let payout = row["payout"].as_str().context("the node's getAggregators reply has no payout address")?;
    let payout = ShieldedAddress::parse(payout).map_err(|e| anyhow::anyhow!("register payout address: {e}"))?;
    let bond = row["bond"].as_str().and_then(|b| b.parse::<u64>().ok()).context("the node's getAggregators reply has no bond")?;
    Ok((nonce, payout, bond))
}

/// `--layout`'s parser: `flat` or `tree`.
fn parse_layout(s: &str) -> Result<randprotocol_core::types::AggregateLayout, String> {
    match s {
        "flat" => Ok(randprotocol_core::types::AggregateLayout::Flat),
        "tree" => Ok(randprotocol_core::types::AggregateLayout::Tree),
        other => Err(format!("--layout is flat or tree, not {other:?}")),
    }
}

/// The chain's `aggregation_tree` section, as `rand_status.aggregation.tree` serves it — a
/// genesis constant, so `--layout tree` reads it once, at start. A node whose genesis has none
/// (or that predates the field) is a named error. Then this build's own rebuild of every pin
/// (`check_tree_pins` over `ex`, the node's startup check — review m7): a daemon whose build
/// does not reproduce the chain's pins would prove for hours a root admission refuses, so it
/// refuses before proving.
async fn daemon_tree_of(
    rpc: &impl AggregateNode,
    ex: &dyn randprotocol_core::confidential::ConfidentialExecutor,
) -> Result<randprotocol_core::ledger::aggregation::TreeConfig> {
    let status = rpc.call("rand_status", serde_json::json!([])).await?;
    let tree = &status["aggregation"]["tree"];
    if tree.is_null() {
        anyhow::bail!("--layout tree: the node's rand_status has no aggregation.tree — this chain's genesis has no aggregation_tree section");
    }
    let tree = serde_json::from_value::<randprotocol_node::rpc::TreeStatus>(tree.clone())
        .context("rand_status.aggregation.tree does not parse as an aggregation_tree section")?
        .to_config()
        .map_err(|e| anyhow::anyhow!("rand_status.aggregation.tree: {e}"))?;
    randprotocol_node::agg_executor::check_tree_pins(ex, &tree).map_err(|e| {
        anyhow::anyhow!("this build does not reproduce the chain's aggregation_tree pins ({e}); rebuild from the chain's pinned commit before proving")
    })?;
    Ok(tree)
}

/// How many covers a `--layout tree` pass takes from `available` unsealed bundles: `L·2^d` for the
/// largest `1 ≤ d ≤ max_depth` that fits (spec §2's layout rule — a tree covers exactly that many),
/// `None` under `2L`.
fn tree_cover_count(available: usize, tree: &randprotocol_core::ledger::aggregation::TreeConfig) -> Option<usize> {
    (1..=tree.max_depth as u32)
        .rev()
        .map(|d| (tree.leaf_size as usize) << d)
        .find(|n| *n <= available && *n > 0)
}

/// The aggregator's cover assembly: each work row's raw bundle proof decoded, and refused if it
/// declares a modq table (constraint set 9, circuits Task 9b: the recursion verifier is chip-free,
/// `agg_executor::check_inner_chip_free`) — before any rVM work, flat or tree.
fn decode_inner_proofs(raw_proofs: &[Vec<u8>]) -> Result<Vec<randprotocol_zkvm::machine::Proof>> {
    raw_proofs
        .iter()
        .map(|b| {
            let p = postcard::from_bytes::<randprotocol_zkvm::machine::Proof>(b).map_err(|_| anyhow::anyhow!("a work row's proof does not decode"))?;
            randprotocol_node::agg_executor::check_inner_chip_free(&p).map_err(|e| anyhow::anyhow!("a work row's proof: {e}"))?;
            Ok(p)
        })
        .collect()
}

/// The tree's root over the raw bundle proofs (`--layout tree`): the section's leaf and per-level
/// step shapes rebuilt from its pinned heights (`TreeShapes::build`, what admission rebuilds), then
/// `aggregate_tree` on this one machine — `2^d` `rv32n` leaves of `L` proofs, then `d` levels of
/// 2-to-1 steps, each proof checked against its pinned shape before the next level is built on it.
/// Production steps are tier 21 (circuits docs/08 §2: a 256 GB-class host, pending the droplet's
/// measurement).
fn prove_tree_aggregate(
    profile: FriProfile,
    raw_proofs: &[Vec<u8>],
    binding: &[u32; 8],
    tree: &randprotocol_core::ledger::aggregation::TreeConfig,
) -> Result<Vec<u8>> {
    use randprotocol_node::agg_executor::rvm_heights;
    let proofs = decode_inner_proofs(raw_proofs)?;
    let first = proofs.first().context("nothing to aggregate")?;
    let shape = randprotocol_rvm::shape::InnerShape::of(
        profile,
        first.tier,
        first.program_log_height,
        first.input_log_height,
        first.keccak_log_height,
        first.sha256_log_height,
        first.public_log_height,
        first.mem_log_height,
        first.poseidon2_log_height,
    );
    let key_inner = randprotocol_rvm::shape::InnerKey::of(profile, &shape);
    let vk = randprotocol_rvm::aggregate::InnerVerifierKey { shape, key: key_inner };
    let steps: Vec<_> = tree.steps.iter().map(|s| rvm_heights(s.heights)).collect();
    let shapes = randprotocol_rvm::aggregate::TreeShapes::build(profile, &vk, rvm_heights(tree.leaf), &steps)
        .map_err(|e| anyhow::anyhow!("rebuilding the aggregation_tree shapes: {e:?}"))?;
    let m = randprotocol_rvm::machine::Machine::new(profile);
    let t0 = std::time::Instant::now();
    let (root, depth) = randprotocol_rvm::aggregate::aggregate_tree(&m, &vk, &shapes, &proofs, binding, tree.leaf_size as usize)
        .map_err(|e| anyhow::anyhow!("a tree over {} bundles: {e:?}", proofs.len()))?;
    let bytes = root.to_bytes();
    tracing::info!("tree of depth {depth} over {} bundles in {:.1?} ({} root bytes)", proofs.len(), t0.elapsed(), bytes.len());
    Ok(bytes)
}

/// The one rVM aggregate proof over the raw bundle proofs, bound to `binding` — the daemon's
/// only expensive step (~26 min at the test profile), a function of its own so the pass around
/// it can be driven without the rVM.
fn prove_aggregate(profile: FriProfile, raw_proofs: &[Vec<u8>], binding: &[u32; 8]) -> Result<Vec<u8>> {
    let proofs = decode_inner_proofs(raw_proofs)?;
    // The shape is the first proof's; every proof in the set must share it (the chain's
    // admission checks it again).
    let first = proofs.first().context("nothing to aggregate")?;
    let shape = randprotocol_rvm::shape::InnerShape::of(
        profile,
        first.tier,
        first.program_log_height,
        first.input_log_height,
        first.keccak_log_height,
        first.sha256_log_height,
        first.public_log_height,
        first.mem_log_height,
        first.poseidon2_log_height,
    );
    let key_inner = randprotocol_rvm::shape::InnerKey::of(profile, &shape);
    let vk = randprotocol_rvm::aggregate::InnerVerifierKey { shape, key: key_inner };
    let m = randprotocol_rvm::machine::Machine::new(profile);
    let t0 = std::time::Instant::now();
    let a = randprotocol_rvm::aggregate::aggregate(&m, &vk, &proofs, binding, None)
        .map_err(|e| anyhow::anyhow!("aggregating {} bundles: {e:?}", proofs.len()))?;
    let proof_bytes = a.proof.to_bytes();
    tracing::info!("aggregated {} bundles in {:.1?} ({} proof bytes)", proofs.len(), t0.elapsed(), proof_bytes.len());
    Ok(proof_bytes)
}

/// One pass of the aggregate daemon up to the signed transaction (spec §8's shape): the
/// unsealed work list, up to `max_covers` of it, the raw bundles fetched back, one proof over
/// them (`prove`), and the signed aggregate — or `None` when there is nothing to cover.
///
/// What is read before the prove and what after is the point (the interface review's IFACE-8).
/// The prove takes tens of minutes; the payout note's `time` must sit inside the ledger's
/// `TIME_WINDOW` (256 blocks, ~6 min) of the head *at submission*, and its subsidy is the
/// schedule at the `sealed_blocks` of that moment — so both are read after the prove,
/// immediately before the transaction is built; read before it (as they were), every aggregate
/// arrived with a `time` long out of window. Under the genesis `fees.subsidy_net_of_fees` the
/// subsidy is netted against the shares by the ledger's own rule (`minted_subsidy`, the flag read
/// off `rand_getLimits.fee_rules` through the client's cached limits, `AggregateNode::fee_rules`),
/// or the note is sealed at an amount the ledger never pays. That flag and the envelope format
/// are fixed at genesis, so they are read before the prove: a failed first read then costs
/// seconds, not a prove.
/// The nonce is the one thing the proof binds (audit
/// v3, AGG-2), so it is read before; it is read again after, and a pass whose nonce moved
/// meanwhile (another of this key's aggregates, or its unbond, committed) is abandoned rather
/// than submitted to certain refusal. The shares are each cover's bucketed excess, fixed at the
/// bundle's inclusion (IFACE-7) — a cover that left the bucket in the meantime makes the
/// aggregate invalid whatever it pays, and admission names it.
#[cfg(test)]
async fn aggregate_pass(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    prove: impl FnOnce(FriProfile, &[Vec<u8>], &[u32; 8]) -> Result<Vec<u8>>,
) -> Result<Option<randprotocol_core::Transaction>> {
    let Some(proved) = prove_pass(rpc, kp, chain_id, None, prove).await? else {
        return Ok(None);
    };
    Ok(Some(seal_aggregate(rpc, kp, chain_id, &proved).await?))
}

/// [`aggregate_pass`] under `--layout tree`: the section `tree` picks the cover count and the
/// action is a `Tree`, signed under the tree domain.
#[cfg(test)]
async fn aggregate_pass_tree(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    tree: &randprotocol_core::ledger::aggregation::TreeConfig,
    prove: impl FnOnce(FriProfile, &[Vec<u8>], &[u32; 8]) -> Result<Vec<u8>>,
) -> Result<Option<randprotocol_core::Transaction>> {
    let Some(proved) = prove_pass(rpc, kp, chain_id, Some(tree), prove).await? else {
        return Ok(None);
    };
    Ok(Some(seal_aggregate(rpc, kp, chain_id, &proved).await?))
}

/// A pass's work up to the proof: what [`seal_aggregate`] needs to build — and, after a
/// `PayoutMismatch` or an eviction, re-build — the signed aggregate without proving again. The
/// proof commits to `(chain, aggregator, nonce)` and the covers, never to the payout, so a re-seal
/// at a moved schedule reuses it.
struct ProvedAggregate {
    covers: Vec<randprotocol_core::Hash>,
    proof: Vec<u8>,
    nonce: u64,
    shares: u64,
    fees: randprotocol_core::ledger::FeesConfig,
    format: EnvelopeFormat,
    domain: randprotocol_core::BindingDomain,
    /// `Tree` under `--layout tree`: the action's layout and its signing domain.
    layout: randprotocol_core::types::AggregateLayout,
}

/// [`aggregate_pass`]'s first half (`prove_pass`): the work list, the raw bundles, the reads fixed at genesis
/// and the prove.
///
/// `tree` is the chain's `aggregation_tree` section under `--layout tree` (`None`: flat). A tree
/// pass asks for up to `L·2^max_depth` unsealed bundles and takes `L·2^d` of them for the largest
/// `d` they fill ([`tree_cover_count`]), or nothing under `2L`; `prove` then makes the root.
async fn prove_pass(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    tree: Option<&randprotocol_core::ledger::aggregation::TreeConfig>,
    prove: impl FnOnce(FriProfile, &[Vec<u8>], &[u32; 8]) -> Result<Vec<u8>>,
) -> Result<Option<ProvedAggregate>> {
    let status = rpc.call("rand_status", serde_json::json!([])).await?;
    let profile = match status["fri_profile"].as_str().unwrap_or("production") {
        "test" => FriProfile::Test,
        _ => FriProfile::Production,
    };
    // The cover cap is the layout's: flat takes up to `max_covers`, a tree up to its own
    // section's `L·2^max_depth` (`max_covers` does not bound a tree).
    let max_covers = match tree {
        None => status["aggregation"]["max_covers"].as_u64().unwrap_or(0) as usize,
        Some(t) => (t.leaf_size as usize) << t.max_depth,
    };
    let work = rpc.call("rand_getUnsealed", serde_json::json!([0, max_covers.max(1)])).await?;
    let bundles = work["bundles"].as_array().cloned().unwrap_or_default();
    if bundles.is_empty() || max_covers == 0 {
        return Ok(None);
    }
    let take = match tree {
        None => bundles.len().min(max_covers),
        Some(t) => match tree_cover_count(bundles.len(), t) {
            Some(n) => n,
            None => return Ok(None),
        },
    };
    let chosen = &bundles[..take];
    // The raw bundles, back from the node: each one's stored proof is the tape input.
    let mut raw_proofs = Vec::with_capacity(chosen.len());
    let mut covers = Vec::with_capacity(chosen.len());
    let mut shares = 0u64;
    for b in chosen {
        let hash = randprotocol_core::Hash::from_hex(b["hash"].as_str().context("work row has no hash")?)
            .map_err(|e| anyhow::anyhow!("work row hash: {e}"))?;
        let raw = rpc.call("rand_getRawTransaction", serde_json::json!([b["hash"].clone()])).await?;
        let bytes = hex::decode(raw.as_str().context("getRawTransaction answer is not hex")?)?;
        let tx: randprotocol_core::Transaction = bincode::deserialize(&bytes)?;
        let bundle = tx.bundle.as_ref().context("a work row with no bundle")?;
        covers.push(hash);
        // The node's own bucketed excess (IFACE-7), never `fee − BUNDLE_BASE` recomputed
        // here: a token registration under `tokens.burn_registration_fee` is bucketed net
        // of the burned fee, and a note over any other amount is refused at step 5.
        let excess = randprotocol_client::amount_field(&b["excess"]).context("work row has no excess")?;
        shares = shares.saturating_add(excess);
        raw_proofs.push(bundle.proof.clone());
    }
    // The proof binds this aggregator's own `(chain, address, nonce)` (audit v3, AGG-2): the
    // register nonce is read before proving, and the submission below signs the same nonce — a
    // proof made for one nonce verifies at no other.
    let nonce = aggregator_row(rpc, &kp.address()).await?.0;
    let domain = rpc.binding_domain(chain_id).await?;
    // The chain's fee rules (`rand_getLimits.fee_rules`, `docs/fees.md` §1.3): under
    // `subsidy_net_of_fees` the ledger pays `max(schedule, shares)`, not their sum, and derives
    // the note from that — a note sealed at the sum is admitted and applied all the same, but
    // its envelope opens to a commitment that matches no leaf and the wallet drops it. `null`
    // (no flag true), a reply that predates the section and a node with no `rand_getLimits` at
    // all are the default rules. Both these and the envelope format are fixed at genesis, so
    // they come from the client's cached limits — one round trip per daemon, not one per pass
    // (#132) — and are read here, before the prove, so that a first read that fails
    // transiently costs seconds rather than a prove of tens of minutes. Neither is one of the
    // IFACE-8 values that must be read after it.
    let fees = rpc.fee_rules().await?;
    let format = rpc.envelope_format(chain_id).await?;
    let binding = domain.aggregate_binding(chain_id, &kp.address(), nonce);
    let proof_bytes = prove(profile, &raw_proofs, &binding)?;
    let layout = if tree.is_some() { randprotocol_core::types::AggregateLayout::Tree } else { randprotocol_core::types::AggregateLayout::Flat };
    Ok(Some(ProvedAggregate { covers, proof: proof_bytes, nonce, shares, fees, format, domain, layout }))
}

/// [`aggregate_pass`]'s second half, re-run on a re-seal: after the prove, immediately before the
/// transaction, the head, the schedule, the payout and the nonce as they are *now* (IFACE-8);
/// the note sealed at the ledger's own amount and that amount signed as `payout_total`.
async fn seal_aggregate(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    proved: &ProvedAggregate,
) -> Result<randprotocol_core::Transaction> {
    let ProvedAggregate { covers, proof: proof_bytes, nonce, shares, fees, format, domain, layout } = proved;
    let (nonce, shares) = (*nonce, *shares);
    let (nonce_now, payout, _) = aggregator_row(rpc, &kp.address()).await?;
    if nonce_now != nonce {
        anyhow::bail!(
            "the register nonce moved from {nonce} to {nonce_now} while proving; the proof is bound to {nonce} and \
             can never verify — abandoning this pass"
        );
    }
    let status = rpc.call("rand_status", serde_json::json!([])).await?;
    let agg = &status["aggregation"];
    // `subsidy_base` is a decimal string since node N-3 (2026-09-20); `amount_field` reads
    // either encoding, so this daemon works against an older node too.
    let subsidy_base = randprotocol_client::amount_field(&agg["subsidy_base"]).unwrap_or(0);
    let halving = agg["halving_blocks"].as_u64().unwrap_or(1).max(1);
    let n = agg["sealed_blocks"].as_u64().unwrap_or(0);
    let height = status["height"].as_u64().context("the node's status has no height")?;
    // The payment note: the subsidy at the schedule's current index — the part the ledger
    // mints, by its own rule (`minted_subsidy`: the schedule, or under `subsidy_net_of_fees` its
    // shortfall over the shares) — plus the proving shares, sealed to the register's payout
    // address (spec §5.4).
    // Under `fees.usd_subsidy` the schedule is the dollar target at the validator set's voted
    // price while that price is fresh — `rand_getRandPrice`'s `fresh`, judged for the next block,
    // the earliest this aggregate lands — and the RAND schedule otherwise. The node says which;
    // the pass never re-derives the price. One function with the ledger's
    // (`aggregation::schedule_subsidy`), so the note is the one the ledger derives.
    //
    // The two reads (`rand_status`'s height and schedule index, `rand_getRandPrice`) are not one
    // snapshot: a commit can land between them, and the aggregate can land later than the next
    // block. Either way the ledger refuses a `payout_total` it does not pay
    // (`AggregationError::PayoutMismatch`) instead of paying it into a note this envelope cannot
    // open, and `aggregate_round` re-seals — never a lost payout (review 2026-10-09).
    let fresh_price = match fees.usd_subsidy() {
        Some(_) => {
            let p = rpc.call("rand_getRandPrice", serde_json::json!([])).await?;
            if p["fresh"].as_bool() == Some(true) {
                Some(randprotocol_client::amount_field(&p["price_micros_per_rand"]).context("rand_getRandPrice has no price")?)
            } else {
                None
            }
        }
        None => None,
    };
    let schedule_cfg = randprotocol_core::ledger::aggregation::AggregationConfig {
        bond: 0,
        max_covers: 0,
        subsidy_base,
        halving_blocks: halving,
        window: 0,
        admitted_shapes: Vec::new(),
    };
    let schedule = randprotocol_core::ledger::aggregation::schedule_subsidy(n, &schedule_cfg, fees.usd_subsidy(), fresh_price);
    let subsidy = randprotocol_core::ledger::aggregation::minted_subsidy(schedule, shares, fees);
    let time = height as u32 + 1;
    let payout_total = subsidy.saturating_add(shares);
    let (note, envelope) = sealed_withdraw_note(&payout, payout_total, time, *format)?;
    let signature = kp.sign(
        domain
            .aggregate_signing_hash_at(
                *layout,
                chain_id,
                nonce,
                time,
                &note.r,
                covers,
                &randprotocol_core::Hash::digest(proof_bytes),
                &randprotocol_core::types::actions::envelope_digest(&envelope),
                payout_total,
            )
            .as_bytes(),
    );
    Ok(randprotocol_core::Transaction {
        chain_id,
        bundle: None,
        action: randprotocol_core::Action::Aggregate {
            covers: covers.clone(),
            proof: proof_bytes.clone(),
            aggregator: kp.address(),
            nonce,
            time,
            r: note.r,
            envelope,
            signature,
            payout_total,
            layout: *layout,
        },
    })
}

/// How many times one pass re-seals its proof after a `PayoutMismatch` refusal or an eviction
/// before the pass fails (and, under `--watch`, the next pass proves afresh).
const MAX_RESEALS: u32 = 4;

/// Whether a submission was refused because its signed `payout_total` is not what the ledger
/// pays now (`AggregationError::PayoutMismatch`, whose message names the field).
fn is_payout_mismatch(reason: &str) -> bool {
    reason.contains("payout_total is")
}

/// What became of a submitted aggregate: committed (at a height, when the node says which), or
/// dropped — refused for its payout, or evicted from the pool and never committed — and to be
/// re-sealed.
enum Landing {
    Committed(Option<u64>),
    Dropped(String),
}

/// How many consecutive `unknown` answers, with the committed register nonce unmoved, make an
/// aggregate evicted rather than in flight. A node prunes its pool against the tip — the
/// certified, not yet committed, block — so an aggregate inside such a block is out of the pool
/// and `unknown` until the three-chain rule commits it: on nearly every successful aggregate, for a
/// few blocks (re-review 2026-10-09). 200 polls is a minute at the 300 ms poll.
const UNKNOWN_POLLS: u32 = 200;

/// Poll `hash` until it commits, is dropped, or `timeout` passes (an error). `me` and `nonce` are
/// the aggregator and the register nonce the aggregate signed: while the node answers `unknown`,
/// the committed nonce having moved past `nonce` means this key's action at `nonce` committed —
/// confirmed by asking for the transaction once more — and only an `unknown` that persists for
/// [`UNKNOWN_POLLS`] with the nonce unmoved is an eviction. A rejection is a re-seal only when it
/// names the payout (`PayoutMismatch`); any other rejection is the pass's error, as before.
async fn wait_for_aggregate(
    rpc: &impl AggregateNode,
    me: &randprotocol_core::Address,
    nonce: u64,
    hash: &randprotocol_core::Hash,
    timeout: Duration,
    poll: Duration,
) -> Result<Landing> {
    let start = std::time::Instant::now();
    let mut unknown = 0u32;
    loop {
        match rpc.transaction_state(hash).await? {
            TxState::Committed(height) => return Ok(Landing::Committed(Some(height))),
            TxState::Rejected(reason) if is_payout_mismatch(&reason) => return Ok(Landing::Dropped(reason)),
            TxState::Rejected(reason) => anyhow::bail!("aggregate {hash} rejected: {reason}"),
            TxState::Pending => unknown = 0,
            TxState::Unknown => {
                if aggregator_row(rpc, me).await?.0 > nonce {
                    // The nonce this aggregate signed is spent on the committed state: it landed
                    // (a commit between the two reads is why the status is asked again).
                    return Ok(Landing::Committed(match rpc.transaction_state(hash).await? {
                        TxState::Committed(height) => Some(height),
                        _ => None,
                    }));
                }
                unknown += 1;
                if unknown >= UNKNOWN_POLLS {
                    return Ok(Landing::Dropped(format!("evicted from the pool ({UNKNOWN_POLLS} polls unknown, nonce {nonce} unspent)")));
                }
            }
        }
        if start.elapsed() > timeout {
            anyhow::bail!("aggregate {hash} not committed within {timeout:?}");
        }
        tokio::time::sleep(poll).await;
    }
}

/// How the aggregate daemon runs: once, or `--watch` on an interval with a cap on consecutive
/// failed passes.
struct DaemonConfig {
    watch: bool,
    /// The sleep between passes in `--watch` mode, after a sealed, an empty and a failed pass
    /// alike (zero in tests).
    interval: Duration,
    no_wait: bool,
    /// `--watch-max-failures`: this many failed passes in a row end the loop with an error. A
    /// pass that seals or finds nothing to cover resets the count. At least 1.
    max_failures: u32,
    /// `--layout tree`: the chain's `aggregation_tree` section, read once at start (a genesis
    /// constant); `None` is the flat daemon.
    tree: Option<randprotocol_core::ledger::aggregation::TreeConfig>,
}

/// The aggregate daemon: [`aggregate_pass`], submitted, and `--watch` loops it on the interval;
/// every pass is one proving job.
async fn aggregate_daemon(
    key: &std::path::Path,
    rpc_url: &str,
    mut cfg: DaemonConfig,
    layout: randprotocol_core::types::AggregateLayout,
) -> Result<()> {
    let kp = load_keypair(key)?;
    let rpc = RpcClient::new(rpc_url.to_string());
    let chain_id = rpc.chain_id().await?;
    if layout == randprotocol_core::types::AggregateLayout::Tree {
        let status = rpc.call("rand_status", serde_json::json!([])).await?;
        let profile = match status["fri_profile"].as_str().unwrap_or("production") {
            "test" => FriProfile::Test,
            _ => FriProfile::Production,
        };
        // The pin rebuild is minutes at production (the section's programs and keys), once at
        // start, before any pass; the proving it guards is hours.
        let ex = std::sync::Arc::new(randprotocol_node::agg_executor::AggExecutor::new(profile));
        let tree = daemon_tree_of(&rpc, ex.as_ref()).await?;
        tracing::info!("aggregate --layout tree: L = {}, max_depth {}, {} listed levels", tree.leaf_size, tree.max_depth, tree.steps.len());
        cfg.tree = Some(tree.clone());
        return aggregate_loop(&rpc, &kp, chain_id, &cfg, move |p: FriProfile, raw: &[Vec<u8>], b: &[u32; 8]| prove_tree_aggregate(p, raw, b, &tree)).await;
    }
    aggregate_loop(&rpc, &kp, chain_id, &cfg, prove_aggregate).await
}

/// The daemon's loop over a node, apart from the key file and the RPC client so a test can drive
/// it. Without `--watch` one pass runs and its error is the command's. With it, a failed pass is
/// logged at `warn` with its error chain and retried after the interval — unless it is of the
/// [`StopError`] class, which ends the loop at once, or it is the `max_failures`-th failure in a
/// row, which ends it with an error naming the cap.
async fn aggregate_loop(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    cfg: &DaemonConfig,
    prove: impl Fn(FriProfile, &[Vec<u8>], &[u32; 8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let mut failures = 0u32;
    let mut first = true;
    loop {
        // The first round trusts the chain id the caller read at start; each later one re-reads it.
        let recheck_chain = !std::mem::take(&mut first);
        match aggregate_round(rpc, kp, chain_id, cfg, recheck_chain, &prove).await {
            Ok(sealed) => {
                failures = 0;
                if !cfg.watch {
                    if !sealed {
                        println!("nothing to cover right now");
                    }
                    return Ok(());
                }
            }
            Err(e) if !cfg.watch => return Err(e),
            Err(e) if stop_reason(&e).is_some() => {
                tracing::error!("aggregate pass failed with an error no retry can cure; stopping: {e:#}");
                return Err(e);
            }
            Err(e) => {
                failures += 1;
                if failures >= cfg.max_failures {
                    return Err(e.context(format!(
                        "{failures} consecutive aggregate passes failed (--watch-max-failures {}); giving up",
                        cfg.max_failures
                    )));
                }
                let what = if e.chain().any(|c| c.is::<NotRegistered>()) {
                    "this key is not registered yet (pending `register`?)"
                } else {
                    "aggregate pass failed"
                };
                tracing::warn!("{what} ({failures} of {} in a row allowed); retrying in {:?}: {e:#}", cfg.max_failures, cfg.interval);
            }
        }
        tokio::time::sleep(cfg.interval).await;
    }
}

/// One round of the daemon: the chain check (`recheck_chain`), the pass and the submission. `true`
/// when an aggregate was submitted, `false` when there was nothing to cover.
async fn aggregate_round(
    rpc: &impl AggregateNode,
    kp: &Keypair,
    chain_id: u64,
    cfg: &DaemonConfig,
    recheck_chain: bool,
    prove: impl FnOnce(FriProfile, &[Vec<u8>], &[u32; 8]) -> Result<Vec<u8>>,
) -> Result<bool> {
    // The node behind the URL can be restarted onto another chain while the daemon runs; the
    // chain id it signs for is the one read at start, so a change is a stop, not a retry. Checked
    // at the start of each pass after the first: a restart during a prove surfaces one pass later
    // — that pass's aggregate is refused at the mempool (a retryable failure), and the next pass's
    // check stops the daemon.
    if recheck_chain {
        let now = rpc.call("rand_chainId", serde_json::json!([])).await?.as_u64().context("the node's chain id is not a number")?;
        if now != chain_id {
            return Err(StopError::ChainIdMismatch { expected: chain_id, got: now }.into());
        }
    }
    let Some(proved) = prove_pass(rpc, kp, chain_id, cfg.tree.as_ref(), prove).await? else {
        return Ok(false);
    };
    let covered = proved.covers.len();
    // Seal, submit, wait — and re-seal (never re-prove) when the chain refuses the payout or the
    // pool evicts the aggregate because the schedule moved under it (a price vote, the price going
    // stale, a halving, another aggregate first): the proof does not commit to the payout, the
    // ledger refuses a `payout_total` it does not pay (review 2026-10-09), and the next seal
    // reads the schedule afresh. The pause is a block's worth (the interval, at most 2 s; 0 in
    // tests), so a node still a block behind the edge has moved on.
    let pause = cfg.interval.min(Duration::from_secs(2));
    // The status poll: 300 ms, or the interval when shorter (0 in tests).
    let poll = cfg.interval.min(Duration::from_millis(300));
    let mut attempt = 0u32;
    loop {
        let tx = seal_aggregate(rpc, kp, chain_id, &proved).await?;
        let hash = match rpc.send_transaction(&tx).await {
            Ok(hash) => hash,
            Err(e) if is_payout_mismatch(&format!("{e:#}")) && attempt < MAX_RESEALS => {
                attempt += 1;
                tracing::warn!("aggregate refused for its payout ({e:#}); re-sealing (attempt {attempt} of {MAX_RESEALS})");
                tokio::time::sleep(pause).await;
                continue;
            }
            Err(e) => return Err(e),
        };
        if cfg.no_wait {
            println!("submitted aggregate {hash} ({covered} covered)");
            return Ok(true);
        }
        let signed_nonce = match &tx.action {
            randprotocol_core::Action::Aggregate { nonce, .. } => *nonce,
            _ => unreachable!("seal_aggregate builds an aggregate"),
        };
        match wait_for_aggregate(rpc, &kp.address(), signed_nonce, &hash, wallet::COMMIT_TIMEOUT, poll).await? {
            Landing::Committed(Some(height)) => {
                println!("submitted aggregate {hash} ({covered} covered)\n  committed in block {height}");
                return Ok(true);
            }
            Landing::Committed(None) => {
                println!("submitted aggregate {hash} ({covered} covered)\n  committed (its register nonce is spent)");
                return Ok(true);
            }
            Landing::Dropped(reason) if attempt < MAX_RESEALS => {
                attempt += 1;
                tracing::warn!("aggregate {hash} dropped ({reason}); re-sealing (attempt {attempt} of {MAX_RESEALS})");
                tokio::time::sleep(pause).await;
            }
            Landing::Dropped(reason) => anyhow::bail!("aggregate {hash} dropped ({reason}) after {MAX_RESEALS} re-seals"),
        }
    }
}

/// The shortest history a node may keep: shorter than an hour and a node that restarts on the
/// hour has nothing for a peer to sync from.
pub const MIN_PRUNE_HISTORY: Duration = Duration::from_secs(3600);

/// `<n>m`, `<n>h` or `<n>d`.
/// `--dandelion-fluff-prob`: a probability, in `[0, 1]`.
pub fn parse_fluff_prob(s: &str) -> Result<f64, String> {
    match s.parse::<f64>() {
        Ok(q) if (0.0..=1.0).contains(&q) => Ok(q),
        _ => Err(format!("{s:?} is not a probability in [0, 1]")),
    }
}

/// RPC-201: whether this node refuses `rand_getScanLeaves`, from its two flags and the release
/// it is (`version`, the crate's `major.minor.patch[-pre]`). `--disable-scan-leaves` refuses and
/// `--enable-scan-leaves` serves, on any release; with neither, a release before v0.9.0 serves
/// (wallets before v0.8.3 still scan with it) and v0.9.0 or later refuses — the owner's decision
/// of 2026-11-05 (monorepo#39), taken by the version so the flip needs no edit at the bump. A
/// version that does not parse refuses.
fn scan_leaves_refused(disable: bool, enable: bool, version: &str) -> bool {
    if disable {
        return true;
    }
    if enable {
        return false;
    }
    let mut parts = version.split(['.', '-']).map(|p| p.parse::<u64>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) => (major, minor) >= (0, 9),
        _ => true,
    }
}

/// CON-601: `--max-state-proof-tier`, a perps proof tier (`ledger::perps::TIERS`).
pub fn parse_state_proof_tier(s: &str) -> Result<u8, String> {
    let tiers = randprotocol_core::ledger::perps::TIERS;
    let list = tiers.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(", ");
    match s.parse::<u8>() {
        Ok(t) if tiers.contains(&t) => Ok(t),
        _ => Err(format!("max-state-proof-tier takes a proof tier: one of {list}")),
    }
}

pub fn parse_prune_history(s: &str) -> Result<Duration, String> {
    let usage = "prune-history takes <n>m, <n>h or <n>d";
    if !s.is_ascii() {
        return Err(usage.to_string());
    }
    let (num, unit) = s.split_at(s.len().checked_sub(1).ok_or(usage)?);
    let n: u64 = num.parse().map_err(|_| usage.to_string())?;
    let secs = match unit {
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        "d" => n.checked_mul(86_400),
        _ => return Err(usage.to_string()),
    }
    .ok_or(usage)?;
    let d = Duration::from_secs(secs);
    if d < MIN_PRUNE_HISTORY {
        return Err("prune-history must be at least 1h".to_string());
    }
    Ok(d)
}

/// `rand-node genesis`'s gas flags as the genesis `gas` section (spec §4.2, §4.3, §7.1):
/// `None` without `--gas-price`, so a chain cut without it hashes byte-for-byte as before — and
/// then any of the other three gas flags is an error, never a silently section-less genesis.
/// `rand-node genesis`'s three audit-v6 (POOL-2) additions to `--gas-dynamic`: the two ceilings
/// and the byte load. Each is refused without `--gas-dynamic` (there is no controller for a
/// ceiling to bound), never silently dropped.
#[derive(Clone, Copy, Default)]
struct DynamicExtras<'a> {
    max_gas_price: Option<u64>,
    max_byte_price: Option<u64>,
    byte_load: Option<&'a str>,
}

fn gas_section(
    gas_price: Option<u64>,
    byte_price: Option<u64>,
    bundle_gas_limit: Option<u64>,
    gas_dynamic: Option<&str>,
    extras: DynamicExtras<'_>,
) -> Result<Option<randprotocol_core::gas::GasConfig>> {
    if gas_dynamic.is_none() {
        let given: Vec<&str> = [
            extras.max_gas_price.map(|_| "--max-gas-price"),
            extras.max_byte_price.map(|_| "--max-byte-price"),
            extras.byte_load.map(|_| "--gas-byte-load"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !given.is_empty() {
            anyhow::bail!("{} given without --gas-dynamic: a ceiling or a byte load bounds the dynamic controller, which this genesis would not have", given.join(", "));
        }
    }
    if gas_price.is_none() {
        let given: Vec<&str> = [
            byte_price.map(|_| "--byte-price"),
            bundle_gas_limit.map(|_| "--bundle-gas-limit"),
            gas_dynamic.map(|_| "--gas-dynamic"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !given.is_empty() {
            anyhow::bail!(
                "{} given without --gas-price: the gas section is written only with --gas-price, so this genesis would \
                 have none",
                given.join(", ")
            );
        }
    }
    Ok(match gas_price {
        Some(gas_price) => Some(randprotocol_core::gas::GasConfig {
            gas_price,
            byte_price: byte_price.unwrap_or(randprotocol_core::gas::BYTE_PRICE_DEFAULT),
            bundle_gas_limit: bundle_gas_limit_or_default(bundle_gas_limit),
            metering: randprotocol_core::gas::GasMetering::Circuit,
            dynamic: match gas_dynamic {
                Some(spec) => {
                    let parts: Vec<&str> = spec.split(',').collect();
                    let [target_block_bytes, target_block_gas, adjust_bps] = parts.as_slice() else {
                        anyhow::bail!(
                            "--gas-dynamic {spec} must be <target_block_bytes>,<target_block_gas>,<adjust_bps>"
                        );
                    };
                    let byte_price = byte_price.unwrap_or(randprotocol_core::gas::BYTE_PRICE_DEFAULT);
                    Some(randprotocol_core::gas::DynamicGas {
                        target_block_bytes: target_block_bytes
                            .parse()
                            .with_context(|| format!("--gas-dynamic {spec}: bad target_block_bytes"))?,
                        target_block_gas: target_block_gas
                            .parse()
                            .with_context(|| format!("--gas-dynamic {spec}: bad target_block_gas"))?,
                        adjust_bps: adjust_bps
                            .parse()
                            .with_context(|| format!("--gas-dynamic {spec}: bad adjust_bps"))?,
                        min_gas_price: gas_price,
                        min_byte_price: byte_price,
                        max_gas_price: extras.max_gas_price,
                        max_byte_price: extras.max_byte_price,
                        byte_load: match extras.byte_load {
                            None => None,
                            Some("paying") => Some(randprotocol_core::gas::ByteLoad::Paying),
                            Some(other) => anyhow::bail!("--gas-byte-load {other}: only `paying` is a byte load"),
                        },
                    })
                }
                None => None,
            },
        }),
        None => None,
    })
}

/// `rand-node genesis --bundle-gas-limit`'s value, or its default: what every real hidden-asset
/// bundle proof declares, the tier-14 hash-free ceiling `gas_max(BUNDLE_PROOF_TIER, 0, 0)` (spec
/// §4.3) — also the only value `Genesis::build` accepts (`GasConfig::check`), so a flag naming
/// anything else is refused before the file is written.
fn bundle_gas_limit_or_default(v: Option<u64>) -> u64 {
    v.unwrap_or_else(randprotocol_core::gas::bundle_gas_limit_pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use randprotocol_core::ledger::staking::MIN_STAKE;

    /// `rand-node beacon` (genesis `beacon`): the four subcommands parse with their defaults;
    /// `init` writes the seed file for the key's validator and refuses a second time; and
    /// `commitment` reads it back. `genesis` takes the commitments and the delay (its refusals
    /// are in `tests/genesis_cli.rs`).
    #[tokio::test]
    async fn the_beacon_commands_parse_and_init_writes_the_seed_file_once() {
        use randprotocol_core::ledger::beacon::DEFAULT_SEED_LINKS;
        use randprotocol_node::beacon::{seed_path, SeedFile};
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("node.key.json");
        let kp = Keypair::from_seed([3; 32]).unwrap();
        KeyFile::from_keypair(&kp).write_new(&key).unwrap();
        let (d, k) = (dir.path().to_str().unwrap(), key.to_str().unwrap());
        let beacon = |args: &[&str]| match Cli::try_parse_from([&["rand-node", "beacon"], args].concat()).unwrap().cmd {
            Cmd::Beacon { cmd } => cmd,
            _ => unreachable!(),
        };
        beacon_cmd(beacon(&["init", "--datadir", d, "--key", k, "--chain-id", "22", "--links", "32"])).await.unwrap();
        let file = SeedFile::read(&seed_path(dir.path())).unwrap();
        assert_eq!((file.chain_id, file.validator().unwrap(), file.seeds.len(), file.seeds[0].links), (22, kp.address(), 1, 32));
        let again = beacon_cmd(beacon(&["init", "--datadir", d, "--key", k, "--chain-id", "22"])).await.unwrap_err();
        assert!(format!("{again:#}").contains("refusing to overwrite"), "{again:#}");
        assert_eq!(SeedFile::read(&seed_path(dir.path())).unwrap(), file, "the refused init left the file alone");
        beacon_cmd(beacon(&["commitment", "--datadir", d])).await.unwrap();
        assert!(beacon_cmd(beacon(&["commitment", "--datadir", dir.path().join("none").to_str().unwrap()])).await.is_err());
        // Defaults: the tools' chain length, the local RPC, waiting for the commit.
        assert!(matches!(beacon(&["init", "--datadir", d, "--key", k, "--chain-id", "1"]), BeaconCmd::Init { links: DEFAULT_SEED_LINKS, .. }));
        let BeaconCmd::Recommit { links, staking, .. } = beacon(&["recommit", "--datadir", d, "--key", k]) else { panic!("recommit") };
        assert_eq!((links, staking.rpc.as_str(), staking.no_wait), (DEFAULT_SEED_LINKS, "http://127.0.0.1:8545", false));
        assert!(matches!(beacon(&["status", "--datadir", d]), BeaconCmd::Status { .. }));
        assert!(Cli::try_parse_from(["rand-node", "beacon", "init", "--datadir", d]).is_err(), "init needs the key and the chain id");

        // `genesis`: the flags.
        let c = format!("{}={}", kp.address().to_base58(), file.seeds[0].commitment);
        let parsed = Cli::try_parse_from(["rand-node", "genesis", "--validator", "k,1000,p", "--beacon-commitment", &c, "--beacon-commit-delay-blocks", "300"]).unwrap();
        let Cmd::Genesis { beacon_commitments, beacon_commit_delay_blocks, .. } = parsed.cmd else { panic!("genesis") };
        assert_eq!((beacon_commitments, beacon_commit_delay_blocks), (vec![c.clone()], Some(300)));
    }

    /// Issue #60: every subcommand that opens RocksDB raises the open-files limit first — not
    /// only `run`, whose `node::start` did it since #41. `verify --repair` is the one that
    /// matters most: it runs by hand, under a login shell's limit, on a node already in trouble.
    #[test]
    fn every_subcommand_that_opens_the_database_raises_the_open_files_limit() {
        let cmd = |args: &[&str]| Cli::try_parse_from(std::iter::once("rand-node").chain(args.iter().copied())).unwrap().cmd;
        for args in [
            &["verify", "--datadir", "d"][..],
            &["verify", "--datadir", "d", "--repair"],
            &["db", "drop-receipts-index", "--datadir", "d"],
            &["db", "restore-multisig-blob", "--datadir", "d"],
            &["init", "--datadir", "d", "--genesis", "g.json"],
            &["run", "--datadir", "d", "--key", "k.json"],
        ] {
            assert!(opens_storage(&cmd(args)), "`rand-node {}` opens RocksDB under the shell's open-files limit", args.join(" "));
        }
        for args in [&["status"][..], &["keygen", "--out", "k.json"], &["address", "--key", "k.json"]] {
            assert!(!opens_storage(&cmd(args)), "`rand-node {}` opens no database", args.join(" "));
        }
    }

    /// MSA-4: `--max-multisig-accounts` is unset by default (no cap) and takes a count.
    #[test]
    fn msa4_the_multisig_accounts_flag_takes_a_count_and_defaults_to_none() {
        let run = |extra: &[&str]| {
            let args = ["rand-node", "run", "--datadir", "d", "--key", "k.json"].into_iter().chain(extra.iter().copied());
            match Cli::try_parse_from(args).map(|c| c.cmd) {
                Ok(Cmd::Run { max_multisig_accounts, .. }) => Ok(max_multisig_accounts),
                Ok(_) => unreachable!("a run"),
                Err(e) => Err(e.to_string()),
            }
        };
        assert_eq!(run(&[]).unwrap(), None, "default: no cap");
        assert_eq!(run(&["--max-multisig-accounts", "64"]).unwrap(), Some(64));
        assert!(run(&["--max-multisig-accounts", "many"]).is_err());
    }

    /// CON-601: `--max-state-proof-tier` is unset by default (the node sizes the cap from its
    /// memory) and takes a perps proof tier, nothing else.
    #[test]
    fn con601_the_state_proof_tier_flag_takes_a_proof_tier() {
        let run = |extra: &[&str]| {
            let args = ["rand-node", "run", "--datadir", "d", "--key", "k.json"].into_iter().chain(extra.iter().copied());
            match Cli::try_parse_from(args).map(|c| c.cmd) {
                Ok(Cmd::Run { max_state_proof_tier, .. }) => Ok(max_state_proof_tier),
                Ok(_) => unreachable!("a run"),
                Err(e) => Err(e.to_string()),
            }
        };
        assert_eq!(run(&[]).unwrap(), None, "default: sized from the host");
        assert_eq!(run(&["--max-state-proof-tier", "16"]).unwrap(), Some(16));
        assert_eq!(run(&["--max-state-proof-tier", "20"]).unwrap(), Some(20));
        for bad in ["15", "22", "0", "x", "256", ""] {
            let e = run(&["--max-state-proof-tier", bad]).unwrap_err();
            assert!(e.contains("max-state-proof-tier"), "{bad:?}: {e}");
        }
        assert_eq!(parse_state_proof_tier("18"), Ok(18));
        assert!(parse_state_proof_tier("17").unwrap_err().contains("10, 12, 14, 16, 18, 20"));
    }

    /// VK-2 (monorepo#17): the public listener can be turned on from the environment, which is
    /// what the committed drop-in does — the same variable, the same loopback address, and no
    /// other setting — so it works on any unit without rewriting `ExecStart`. The flag still
    /// works and nothing is listened on without one of them.
    #[test]
    fn the_committed_drop_in_turns_the_public_listener_on_through_the_environment() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let run = cmd.find_subcommand("run").expect("run");
        let arg = run.get_arguments().find(|a| a.get_id() == "public_rpc").expect("--public-rpc");
        assert_eq!(arg.get_env().and_then(|v| v.to_str()), Some("RAND_NODE_PUBLIC_RPC"));
        assert_eq!(arg.get_long(), Some("public-rpc"));

        let dropin = include_str!("../../../deploy/systemd/rand-node.service.d/60-public-rpc.conf");
        let set: Vec<&str> = dropin.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        assert_eq!(set, ["[Service]", "Environment=RAND_NODE_PUBLIC_RPC=127.0.0.1:8546"], "the drop-in sets the one variable and nothing else");
        let addr = set[1].rsplit('=').next().unwrap();
        assert!(addr.parse::<SocketAddr>().expect("an address the flag parses").ip().is_loopback(), "loopback only: the proxy or tunnel is what faces the Internet");

        // The flag itself, as before; without it (and without the variable) no public listener.
        let parsed = |extra: &[&str]| {
            let args = ["rand-node", "run", "--datadir", "d", "--key", "k.json"].into_iter().chain(extra.iter().copied());
            match Cli::try_parse_from(args).map(|c| c.cmd) {
                Ok(Cmd::Run { public_rpc, .. }) => public_rpc,
                _ => unreachable!("a run"),
            }
        };
        assert_eq!(parsed(&["--public-rpc", "127.0.0.1:8546"]), Some("127.0.0.1:8546".parse().unwrap()));
        if std::env::var_os("RAND_NODE_PUBLIC_RPC").is_none() {
            assert_eq!(parsed(&[]), None);
        }
    }

    /// Audit v12, PRIV-601: a node publishes its transactions on the anonymous lane only unless
    /// `--legacy-tx-publish` asks for the signed legacy copy too; `--anonymous-tx-only` stays its
    /// own flag.
    #[test]
    fn the_legacy_signed_copy_is_opt_in() {
        let run = |extra: &[&str]| {
            let args = ["rand-node", "run", "--datadir", "d", "--key", "k.json"].into_iter().chain(extra.iter().copied());
            match Cli::try_parse_from(args).map(|c| c.cmd) {
                Ok(Cmd::Run { legacy_tx_publish, anonymous_tx_only, legacy_tx_relay, .. }) => (legacy_tx_publish, anonymous_tx_only, legacy_tx_relay),
                _ => unreachable!("a run"),
            }
        };
        assert_eq!(run(&[]), (false, false, false), "no signed legacy copy by default");
        assert_eq!(run(&["--legacy-tx-publish"]), (true, false, false));
        assert_eq!(run(&["--anonymous-tx-only"]), (false, true, false));
        // monorepo#27: the flag that keeps the legacy topic on a release that leaves it by default.
        assert_eq!(run(&["--legacy-tx-relay"]), (false, false, true));
    }

    /// Issue #145: Dandelion++ is on by default at q = 0.1 and a 3 s embargo; each flag parses,
    /// and a probability outside [0, 1], an unknown mode or an embargo under 100 ms is refused.
    #[test]
    fn the_dandelion_flags_default_on_and_refuse_nonsense() {
        let run = |extra: &[&str]| {
            let args = ["rand-node", "run", "--datadir", "d", "--key", "k.json"].into_iter().chain(extra.iter().copied());
            match Cli::try_parse_from(args).map(|c| c.cmd) {
                Ok(Cmd::Run { dandelion, dandelion_fluff_prob, dandelion_embargo_ms, .. }) => Ok((dandelion, dandelion_fluff_prob, dandelion_embargo_ms)),
                Ok(_) => unreachable!("a run"),
                Err(e) => Err(e.to_string()),
            }
        };
        assert_eq!(run(&[]).unwrap(), ("on".to_string(), 0.1, 3000));
        assert_eq!(
            run(&["--dandelion", "off", "--dandelion-fluff-prob", "0.25", "--dandelion-embargo-ms", "8000"]).unwrap(),
            ("off".to_string(), 0.25, 8000)
        );
        assert_eq!(run(&["--dandelion-fluff-prob", "1"]).unwrap().1, 1.0);
        for bad in [
            &["--dandelion", "maybe"][..],
            &["--dandelion-fluff-prob", "1.5"],
            &["--dandelion-fluff-prob", "-0.1"],
            &["--dandelion-fluff-prob", "NaN"],
            &["--dandelion-embargo-ms", "50"],
        ] {
            assert!(run(bad).is_err(), "{bad:?} accepted");
        }
    }
    use randprotocol_zkvm::machine::FriProfile;

    /// The chain-9 genesis arms (spec §2.3): the section parses from the flag spellings, the
    /// digest round-trips as the circuits docs spell it, and the activation placeholder dies at
    /// validation — a fleet can never be cut from FILL-AT-ACTIVATION values.
    #[test]
    fn the_aggregation_flags_parse_and_the_zero_digest_placeholder_is_refused() {
        use randprotocol_core::types::{DeclaredShape, FriProfile as CoreProfile};
        let digest_hex = "33a94ec690bb7cbe5a3d4564967460996277ac61b539f6525b5fe7f92992a1c8";
        let hc_hex = "00".repeat(31) + "2a";
        let mut cfg = parse_aggregation_config("100,3,100,210000,256").unwrap();
        assert_eq!(cfg.bond, 100 * UNITS_PER_RAND);
        assert_eq!(cfg.max_covers, 3);
        assert_eq!(cfg.subsidy_base, 100 * UNITS_PER_RAND);
        assert_eq!(cfg.halving_blocks, 210_000);
        assert_eq!(cfg.window, 256);
        let shape = parse_admitted_shape(&format!("production,21,12,10,0,0,2,16,{hc_hex},{digest_hex}")).unwrap();
        assert_eq!(
            shape.shape,
            DeclaredShape {
                profile: CoreProfile::Production,
                tier: 21,
                program_log_height: 12,
                input_log_height: 10,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 2,
                mem_log_height: 16,
            }
        );
        assert_eq!(shape.hc, randprotocol_core::Hash([0u8; 31].into_iter().chain([0x2a]).collect::<Vec<u8>>().try_into().unwrap()));
        assert_eq!(
            shape.aggregate_program_digest,
            [0x33a94ec690bb7cbe, 0x5a3d456496746099, 0x6277ac61b539f652, 0x5b5fe7f92992a1c8],
            "the digest words, in the docs' own order"
        );
        // The placeholder: all-zero digest words, refused by name.
        let mut placeholder = parse_aggregation_config("100,3,100,210000,256").unwrap();
        let mut bad = parse_admitted_shape(&format!("production,21,12,10,0,0,2,16,{hc_hex},{digest_hex}")).unwrap();
        bad.aggregate_program_digest = [0; 4];
        placeholder.admitted_shapes = vec![bad];
        let mut g = pinned_genesis();
        g.aggregation = Some(placeholder);
        match g.build(&ZkExecutor::new(FriProfile::Test)) {
            Err(randprotocol_core::genesis::GenesisError::BadAggregationConfig(m)) => {
                assert!(m.contains("placeholder"), "{m}");
            }
            other => panic!("the placeholder must be refused, got {other:?}"),
        }
        // CHAIN9-1: a Production shape on this test-profile genesis is refused by name — the
        // admitted profile must be the chain's own (audit v3).
        let mut g_bad_profile = pinned_genesis();
        let mut bad_profile = cfg.clone();
        bad_profile.admitted_shapes = vec![shape];
        g_bad_profile.aggregation = Some(bad_profile);
        match g_bad_profile.build(&ZkExecutor::new(FriProfile::Test)) {
            Err(randprotocol_core::genesis::GenesisError::BadAggregationConfig(m)) => {
                assert!(m.contains("Production"), "{m}");
            }
            other => panic!("a Production shape on a test chain must be refused, got {other:?}"),
        }
        // And the real thing builds, with the register empty and the gated root — at the chain's
        // own profile and the pinned bundle header (IFACE-9: the inner tier 14, the binding's
        // public height 7 under constraint set 7's 2^7 floor; 19 is an rVM *aggregate* tier, never a bundle's).
        let test_shape = parse_admitted_shape(&format!("test,14,12,10,0,0,7,16,{hc_hex},{digest_hex}")).unwrap();
        cfg.admitted_shapes = vec![test_shape];
        let mut g2 = pinned_genesis();
        g2.aggregation = Some(cfg);
        let built = g2.build(&ZkExecutor::new(FriProfile::Test)).unwrap();
        assert!(built.ledger.aggregators().is_empty());
        assert!(built.ledger.aggregation().is_some());
    }

    /// Chain 12, the running chain, byte for byte: its genesis file has no `max_program_words`,
    /// so it must build the very hash its fleet runs on (`deploy/run-a.sh`'s `data-a-605eb783`):
    /// an optional genesis field must never move a genesis that leaves it out.
    ///
    /// That is all this pins. It does **not** make this build safe to run on chain 12: the build
    /// is chain-13-only. `Action::Deploy`, `ProgramRecord` and `CallReceipt` changed encoding (the
    /// public words, `public_digest`/`public_len`, `h_pub`), non-canonical proof encodings are now
    /// refused, and the sync wire carries byte strings, so it must not be same-chain-updated onto
    /// chain 12 (CHANGELOG, v0.4 Known limits).
    /// Audit v6, STAKE-2: the `admit` commands. `sign` prints one vote line; `submit` checks
    /// every line against the chain's own admission message before it sends anything — a vote for
    /// another genesis or another candidate is named, a voter listed twice is refused — and puts
    /// the votes in the ascending voter order the ledger requires. The candidate is taken as a
    /// key, as the registration `rand-node register` printed, or as a file holding either.
    #[test]
    fn the_admit_commands_sign_check_and_order_the_votes() {
        let cli = Cli::try_parse_from([
            "rand-node", "admit", "sign", "--candidate", "ab", "--key", "k.json", "--genesis-hash", "00",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::Admit { cmd: AdmitCmd::Sign { .. } }));
        let cli = Cli::try_parse_from([
            "rand-node", "admit", "submit", "--candidate", "ab", "--signature", "a:b", "--signature", "c:d",
        ])
        .unwrap();
        let Cmd::Admit { cmd: AdmitCmd::Submit { signatures, rpc, no_wait, .. } } = cli.cmd else { panic!("admit submit") };
        assert_eq!((signatures.len(), rpc.as_str(), no_wait), (2, "http://127.0.0.1:8545", false));
        assert!(Cli::try_parse_from(["rand-node", "admit", "submit", "--candidate", "ab"]).is_err(), "at least one vote");

        let key = |n: u8| Keypair::from_seed([n; 32]).unwrap();
        let (candidate, genesis) = (key(9), randprotocol_core::Hash::digest(b"this chain"));
        // The candidate, three ways.
        let as_key = parse_candidate(&candidate.public_key().to_hex()).unwrap();
        assert_eq!(&as_key, candidate.public_key());
        let payout = ShieldedAddress { pk: [1; 8], kem_ek: vec![2; randprotocol_core::notes::KEM_EK_BYTES] };
        let registration = Registration {
            public_key: candidate.public_key().clone(),
            payout: payout.clone(),
            signature: candidate.sign(randprotocol_core::types::actions::registration_message(7, &payout).as_bytes()),
        };
        let blob = hex::encode(registration.encode());
        assert_eq!(&parse_candidate(&blob).unwrap(), candidate.public_key());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("registration.txt");
        std::fs::write(&file, format!("validator {} on chain 7\nregistration: {blob}\n", candidate.address())).unwrap();
        assert_eq!(&parse_candidate(file.to_str().unwrap()).unwrap(), candidate.public_key());
        assert!(parse_candidate("not-hex").is_err());
        assert!(parse_candidate("abcd").is_err(), "hex, but neither a key nor a registration");

        // The votes: checked, sorted, each voter once.
        let lines: Vec<String> = [3u8, 1, 2].iter().map(|n| admit_vote_line(&key(*n), &genesis, candidate.public_key())).collect();
        let randprotocol_core::Action::AdmitValidator { candidate: named, signatures } =
            admit_action(&genesis, candidate.public_key(), &lines).unwrap()
        else {
            panic!("an admission")
        };
        assert_eq!(&named, candidate.public_key());
        let voters: Vec<_> = signatures.iter().map(|(k, _)| k.address()).collect();
        let mut sorted = voters.clone();
        sorted.sort();
        assert_eq!(voters, sorted, "ascending voter order");
        assert_eq!(voters.len(), 3);
        let message = admit_validator_message(&genesis, &candidate.address());
        assert!(signatures.iter().all(|(k, s)| k.verify(message.as_bytes(), s)));
        // A vote signed for another genesis, or for another candidate, is named before anything is sent.
        let foreign = admit_vote_line(&key(1), &randprotocol_core::Hash::digest(b"another chain"), candidate.public_key());
        let e = admit_action(&genesis, candidate.public_key(), &[lines[0].clone(), foreign]).unwrap_err().to_string();
        assert!(e.contains(&key(1).address().to_string()) && e.contains("another genesis"), "{e}");
        let other = admit_vote_line(&key(1), &genesis, key(10).public_key());
        assert!(admit_action(&genesis, candidate.public_key(), &[other]).is_err());
        // A voter twice.
        let e = admit_action(&genesis, candidate.public_key(), &[lines[0].clone(), lines[0].clone()]).unwrap_err().to_string();
        assert!(e.contains("votes twice"), "{e}");
        assert!(admit_action(&genesis, candidate.public_key(), &["nocolon".to_string()]).is_err());

        // v0.8.11: `--ceiling` votes and submits an `AdmitStake` instead; an admission vote is
        // not a ceiling vote, nor a vote for another ceiling.
        let ceiling = 5_000 * randprotocol_core::UNITS_PER_RAND;
        let lines: Vec<String> = [3u8, 1, 2].iter().map(|n| admit_vote_line_for(&key(*n), &genesis, candidate.public_key(), Some(ceiling))).collect();
        let randprotocol_core::Action::AdmitStake { validator, ceiling: got, signatures } =
            admit_action_for(&genesis, candidate.public_key(), &lines, Some(ceiling)).unwrap()
        else {
            panic!("a ceiling vote")
        };
        assert_eq!((validator, got, signatures.len()), (candidate.address(), ceiling, 3));
        let message = randprotocol_core::types::actions::admit_stake_message(&genesis, &candidate.address(), ceiling);
        assert!(signatures.iter().all(|(k, s)| k.verify(message.as_bytes(), s)));
        assert!(admit_action_for(&genesis, candidate.public_key(), &lines, Some(ceiling + 1)).is_err());
        assert!(admit_action_for(&genesis, candidate.public_key(), &lines, None).is_err());
        let cli = Cli::try_parse_from([
            "rand-node", "admit", "sign", "--candidate", "ab", "--key", "k.json", "--genesis-hash", "00", "--ceiling", "5000",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::Admit { cmd: AdmitCmd::Sign { ceiling: Some(_), .. } }));
    }

    /// The `price` commands (`fees.usd_subsidy`): `sign` prints one vote line over `(genesis,
    /// price, nonce)`; `submit` reads lines or vote files, checks every vote against this chain's
    /// message for that price and nonce before anything is sent — another genesis, price or nonce
    /// is named, a voter listed twice refused — and orders the votes ascending. Prices are dollars
    /// with at most six decimals.
    /// Issue #214: `keygen --scheme` takes every scheme name (the custody hybrid's too, #216) and defaults to dilithium2;
    /// `pq-legacy-keys` parses and its text names every key and the heights.
    #[test]
    fn keygen_takes_a_scheme_and_pq_legacy_keys_parses() {
        use randprotocol_core::crypto::SigScheme;
        let scheme = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Keygen { scheme, .. } => scheme,
            _ => unreachable!(),
        };
        assert_eq!(scheme(&["rand-node", "keygen"]), SigScheme::Dilithium2);
        for s in SigScheme::ALL {
            assert_eq!(scheme(&["rand-node", "keygen", "--scheme", &s.to_string()]), s);
        }
        assert!(Cli::try_parse_from(["rand-node", "keygen", "--scheme", "ml-dsa-66"]).is_err());
        assert!(matches!(Cli::try_parse_from(["rand-node", "pq-legacy-keys", "--json"]).unwrap().cmd, Cmd::PqLegacyKeys { json: true, .. }));
        let r = randprotocol_core::pq_policy::LegacyKeyReport::new(
            &randprotocol_core::pq_policy::PqPolicy::with_activation(Some(5)).with_level3(Some(9)),
            9,
            &[[1; 32]],
            vec![(randprotocol_core::pq_policy::Level3Role::PauseKey, "pause key".into(), Keypair::from_seed([1; 32]).unwrap().public_key().clone())],
        );
        assert_eq!(
            pq_legacy_keys_text(&r),
            format!("PauseKey pause key dilithium2\n1 legacy key(s) at height 9; agility height 5, level-3 height 9 (in force); custody accounts: {}\n", hex::encode([1u8; 32]))
        );
        // Issue #216: with a custody-hybrid height, an ML-DSA-65 guardian needs the hybrid.
        let r = randprotocol_core::pq_policy::LegacyKeyReport::new(
            &randprotocol_core::pq_policy::PqPolicy::with_activation(Some(5)).with_level3(Some(9)).with_hybrid(Some(12)),
            10,
            &[],
            vec![(
                randprotocol_core::pq_policy::Level3Role::Guardian,
                "guardian 0".into(),
                Keypair::from_seed_with(SigScheme::MlDsa65, [1; 32]).unwrap().public_key().clone(),
            )],
        );
        assert_eq!(
            pq_legacy_keys_text(&r),
            "Guardian guardian 0 ml-dsa-65 (needs hybrid)\n1 legacy key(s) at height 10; agility height 5, level-3 height 9 (in force), custody-hybrid height 12 (not in force); custody accounts: none\n"
        );
    }

    #[test]
    fn the_price_commands_parse_sign_check_and_order_the_votes() {
        let cli = Cli::try_parse_from([
            "rand-node", "price", "sign", "--price", "0.15", "--nonce", "1", "--key", "k.json", "--genesis-hash", "00",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::Price { cmd: PriceCmd::Sign { nonce: 1, .. } }));
        let cli = Cli::try_parse_from(["rand-node", "price", "submit", "--price", "0.15", "--nonce", "2", "--signature", "a:b", "--signature", "votes.txt"]).unwrap();
        let Cmd::Price { cmd: PriceCmd::Submit { signatures, rpc, no_wait, nonce, .. } } = cli.cmd else { panic!("price submit") };
        assert_eq!((signatures.len(), rpc.as_str(), no_wait, nonce), (2, "http://127.0.0.1:8545", false, 2));
        assert!(Cli::try_parse_from(["rand-node", "price", "submit", "--price", "1", "--nonce", "1"]).is_err(), "at least one vote");
        assert!(matches!(Cli::try_parse_from(["rand-node", "price", "status"]).unwrap().cmd, Cmd::Price { cmd: PriceCmd::Status { .. } }));

        assert_eq!(parse_usd_micros("0.15").unwrap(), 150_000);
        assert_eq!(parse_usd_micros("$2").unwrap(), 2_000_000);
        assert_eq!(parse_usd_micros(".000001").unwrap(), 1);
        assert_eq!(parse_usd_micros("12.5").unwrap(), 12_500_000);
        for bad in ["0", "0.0000001", "abc", "", "1.2.3", "-1"] {
            assert!(parse_usd_micros(bad).is_err(), "{bad:?}");
        }
        assert_eq!((format_usd_micros(150_000), format_usd_micros(2_000_000), format_usd_micros(1)), ("0.15".into(), "2".into(), "0.000001".into()));

        let key = |n: u8| Keypair::from_seed([n; 32]).unwrap();
        let genesis = randprotocol_core::Hash::digest(b"this chain");
        let lines: Vec<String> = [3u8, 1, 2].iter().map(|n| price_vote_line(&key(*n), &genesis, 150_000, 1)).collect();
        // Two lines on the command line, one in a vote file.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("votes.txt");
        std::fs::write(&file, format!("{}\n\n", lines[2])).unwrap();
        let read = vote_lines(&[lines[0].clone(), lines[1].clone(), file.to_str().unwrap().to_string()]).unwrap();
        assert_eq!(read, lines);
        let randprotocol_core::Action::SetRandPrice { price_micros_per_rand, nonce, votes } = price_action(&genesis, 150_000, 1, &read).unwrap() else {
            panic!("a price update")
        };
        assert_eq!((price_micros_per_rand, nonce, votes.len()), (150_000, 1, 3));
        let voters: Vec<_> = votes.iter().map(|(k, _)| k.address()).collect();
        let mut sorted = voters.clone();
        sorted.sort();
        assert_eq!(voters, sorted, "ascending voter order");
        let message = set_rand_price_message(&genesis, 150_000, 1);
        assert!(votes.iter().all(|(k, s)| k.verify(message.as_bytes(), s)));
        // Another genesis, price or nonce: named before anything is sent.
        for (g, p, n) in [(randprotocol_core::Hash::digest(b"another chain"), 150_000, 1), (genesis, 150_001, 1), (genesis, 150_000, 2)] {
            let foreign = price_vote_line(&key(1), &g, p, n);
            let e = price_action(&genesis, 150_000, 1, &[foreign]).unwrap_err().to_string();
            assert!(e.contains(&key(1).address().to_string()) && e.contains("another genesis hash, price or nonce"), "{e}");
        }
        let e = price_action(&genesis, 150_000, 1, &[lines[0].clone(), lines[0].clone()]).unwrap_err().to_string();
        assert!(e.contains("votes twice"), "{e}");
        assert!(price_action(&genesis, 150_000, 1, &["nocolon".to_string()]).is_err());
        assert!(vote_lines(&[]).is_err());
    }

    /// Constraint set 11 (Grain Poseidon2 constants) moved every note commitment, Merkle root and
    /// state root, so the committed genesis file of a chain cut under an earlier set — chains 14 to
    /// 21 — no longer builds on this build; its live hash stays pinned in
    /// `constraint_set::CHAIN_CONSTRAINT_SETS` (and `node::CHAINS_THIS_BUILD_CANNOT_RUN`), and the
    /// release line of its own set (v0.8.6 for chain 21) is what reproduces it. This asserts the
    /// refusal `init` and `run` give (`constraint_set::build_genesis`): by chain id, naming the
    /// chain's set and this build's, before any datadir is touched.
    fn refused_as_an_earlier_constraint_set(gen: &Genesis, set: u32) -> String {
        let executor = node::executor_for_profile(&gen.fri_profile).unwrap();
        let e = randprotocol_node::constraint_set::build_genesis(gen, executor.as_ref())
            .err()
            .unwrap_or_else(|| panic!("chain {}'s file built under constraint set 11", gen.chain_id))
            .to_string();
        let (chain, hash, listed) = randprotocol_node::constraint_set::CHAIN_CONSTRAINT_SETS
            .iter()
            .find(|(c, _, _)| *c == gen.chain_id)
            .expect("a listed chain");
        assert_eq!(*listed, set, "chain {chain}'s row");
        assert!(
            e.contains(&format!("chain {chain} (genesis {hash})"))
                && e.contains(&format!("constraint set {set};"))
                && e.contains("this build is constraint set 11")
                && e.contains("does not even build"),
            "{e}"
        );
        e
    }

    #[test]
    fn chain_12s_genesis_file_still_builds_chain_12() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain12.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(gen.max_program_words, None, "chain 12 predates the field");
        assert_eq!(
            (gen.max_proof_bytes, gen.max_block_bytes, gen.max_call_envelope_bytes, gen.max_program_public_words),
            (None, None, None, None),
            "and the call-limits fields"
        );
        let executor = node::executor_for_profile(&gen.fri_profile).unwrap();
        let state = gen.build(executor.as_ref()).unwrap();
        // Constraint set 11 moved every Poseidon2 output, the state root among them: the file (no
        // committed notes to fail) builds, but no longer to chain 12's live hash.
        assert_ne!(state.hash().to_hex(), "605eb7830963833ef897455b98cd2a641aec58e0291460898a5d19ab88760ef0");
        assert_eq!(state.ledger.max_program_words(), randprotocol_core::gas::MAX_PROGRAM_WORDS);
        assert_eq!(state.ledger.max_proof_bytes(), randprotocol_core::gas::MAX_PROOF_BYTES);
        assert_eq!(state.ledger.max_block_bytes(), randprotocol_core::gas::MAX_BLOCK_BYTES);
        assert_eq!(state.ledger.max_call_envelope_bytes(), randprotocol_core::types::actions::MAX_CALL_ENVELOPE_BYTES);
        assert_eq!(state.ledger.max_program_public_words(), 0);
        // Rewriting the file through today's serializer adds none of the new fields.
        let rewritten = gen.to_json();
        for name in ["max_proof_bytes", "max_block_bytes", "max_call_envelope_bytes", "max_program_public_words"] {
            assert!(!rewritten.contains(name), "{name} appeared in chain 12's file");
        }
    }

    /// Chain 13, the running chain, byte for byte, after the RPL `tokens` gate (Task 2 of the
    /// RPL token standard): it has no `bridge` and no `tokens` section, so the gate must not
    /// move its hash by so much as one bit.
    #[test]
    fn chain_13s_genesis_file_still_builds_chain_13() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain13.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(gen.bridge.is_none() && gen.tokens.is_none());
        let executor = node::executor_for_profile(&gen.fri_profile).unwrap();
        let state = gen.build(executor.as_ref()).unwrap();
        // Constraint set 11 moved the state root: the file builds, but not to chain 13's live hash.
        assert_ne!(state.hash().to_hex(), "8123ccac1883a45750e4df6964fb7cd3f0b321798cde4c0ef406a0293939ece3");
        assert!(state.ledger.tokens().is_none());
        // Since the hidden-asset bundle (H3) the file still *builds* to a hash — the hash
        // commits to the file's own `hc_bundle`, not to this build's guest — but it pins the
        // retired 2-in-2-out guest, so this build refuses to run it: a chain-14 build is not a
        // chain-13 node.
        // The retired guest at its set-≤10 digest (constraint set 11 moved the guest's own).
        assert_eq!(word8_to_hex(&state.hc_bundle), "4a27356f379571036025a4a8661c294b0edec2b7cf7fbfd60b472b186cbd4afb", "chain 13 pins the retired guest");
        assert_ne!(state.hc_bundle, ZkExecutor::hc_legacy_bundle());
        assert_ne!(state.hc_bundle, ZkExecutor::hc_bundle());
        let refused = node::check_build_runs_genesis(&state, &ZkExecutor::known_hc_bundles()).unwrap_err().to_string();
        assert!(refused.contains("differs from the genesis hc_bundle"), "{refused}");
    }

    /// Chain 14, the running chain, byte for byte, after the v4 re-review's `staking` fields
    /// (weight cap, entry budget, registration v2) and the bond queue: the file has no
    /// `staking` section, so none of it may move its hash, its state root domain or its epoch-0
    /// set by one bit — and it still loads and builds on this build.
    #[test]
    fn chain_14s_genesis_file_is_refused_by_this_build() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain14.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(gen.staking.is_none(), "chain 14 carries no staking section");
        assert!(!gen.to_json().contains("staking"), "rewriting the file adds no section");
        refused_as_an_earlier_constraint_set(&gen, 6);
    }

    /// Chain 21, the running chain (cut 2026-10-12, v0.8.0), byte for byte, after audit v10's
    /// `multisig.max_accounts` (MSA-4): the file lists none, so its hash may not move by one
    /// bit, its register is unbounded as cut, and rewriting the file adds no field.
    #[test]
    fn chain_21s_genesis_file_is_refused_by_this_build() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain21.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let m = gen.multisig.as_ref().expect("chain 21 carries the treasury");
        assert_eq!((m.accounts.len(), m.max_accounts), (1, None), "chain 21 predates max_accounts");
        assert!(!gen.to_json().contains("max_accounts"), "rewriting the file adds no field");
        let e = refused_as_an_earlier_constraint_set(&gen, 9);
        assert!(e.contains("ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a"), "{e}");
    }

    /// Chain 15, the running chain, byte for byte, after RESCAN-LEDGER-1's
    /// `staking.faucet_minters`, C15-1's bridge replay floor and the v0.6 `hardening_v6` switch:
    /// the file lists none of them, so its
    /// hash may not move by one bit, its bridge root carries no floor, the ledger's minter rule
    /// stays the register row, every node's pool admits the genesis validators' mints only, and
    /// rewriting the file adds no field. Every later genesis-gated field is pinned against this
    /// file the way chain 14's are against its own.
    #[test]
    fn chain_15s_genesis_file_is_refused_by_this_build() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain15.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let staking = gen.staking.as_ref().expect("chain 15 carries a staking section");
        assert_eq!(staking.faucet_minters, None, "chain 15 predates the list");
        let bridge = gen.bridge.as_ref().expect("chain 15 is bridged");
        assert_eq!((bridge.guardian_set_index, bridge.burn_sequence), (Some(1), Some(7)));
        assert_eq!(bridge.min_inbound_sequence, None, "chain 15 carries no replay floor");
        assert_eq!(gen.hardening_v6, None, "chain 15 predates the v0.6 rules (ZKV-11 and the rest)");
        let json = gen.to_json();
        assert!(!json.contains("faucet_minters"), "rewriting the file adds no list");
        assert!(!json.contains("min_inbound_sequence"), "rewriting the file adds no field");
        assert!(!json.contains("hardening_v6"), "nor the v0.6 switch");
        refused_as_an_earlier_constraint_set(&gen, 6);
    }

    /// Split authorisation's genesis `hc_auth` is hashed only when present (after
    /// `hardening_v6`): the committed chain-15 and chain-16 files name none and rewrite without
    /// the field. (That they hashed to their live genesis was checked through constraint set 10;
    /// under set 11 neither file builds, and both are refused by chain id.)
    #[test]
    fn the_genesis_hash_is_unchanged_without_hc_auth() {
        for file in ["genesis-chain15.json", "genesis-chain16.json"] {
            let path = format!("{}/../../deploy/{file}", env!("CARGO_MANIFEST_DIR"));
            let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(gen.hc_auth, None, "{file} predates split authorisation");
            assert!(!gen.to_json().contains("hc_auth"), "{file}: rewriting the file adds no field");
            // Their live hashes (cc30e085…, 20925ae6…) are set 6's and 7's: this build refuses both.
            refused_as_an_earlier_constraint_set(&gen, if gen.chain_id == 15 { 6 } else { 7 });
        }
    }

    /// (Constraint set 11: none of these files builds any more, so the refusal is by chain id —
    /// `constraint_set::build_genesis` — before the hash-keyed guards below could see a hash.)
    ///
    /// v0.6.1 was constraint set 7 and this build is 8: every verifier key moved, so no bundle or
    /// call proof chains 14 and 15 (constraint set 6) committed verifies on this build. Both genesis files pin guest v1, which this build
    /// still carries (a new chain may pin it), so the `hc_bundle` check alone let a v0.6.1 binary
    /// start on either chain — and its startup replay would then refuse the chain's own history.
    /// Chain 16 pins guest v2, also still carried, but this build (split authorisation) changes the
    /// bundle wire and every transaction id, so it would fail at chain 16's first bundle. Chain 17
    /// (v0.6.3, live since 2026-09-29) pins bundle guest v3 and `hc_auth`, both still carried, and
    /// committed its proofs under constraint set 7. The startup guard names all four and refuses
    /// them before any datadir is opened — at `run` (`check_build_runs_genesis`) and `verify`
    /// (`refuse_chains_this_build_cannot_run`).
    #[test]
    fn this_build_refuses_chains_14_to_17() {
        for (chain, file, set) in [
            (14, "genesis-chain14.json", 6),
            (15, "genesis-chain15.json", 6),
            (16, "genesis-chain16.json", 7),
            (17, "genesis-chain17.json", 7),
        ] {
            let path = format!("{}/../../deploy/{file}", env!("CARGO_MANIFEST_DIR"));
            let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(gen.chain_id, chain);
            let e = refused_as_an_earlier_constraint_set(&gen, set);
            assert!(e.contains("Nothing was written"), "{e}");
            // The hash-keyed guard `run` and `verify` share still lists the chain.
            assert!(node::CHAINS_THIS_BUILD_CANNOT_RUN.iter().any(|(c, _, _)| *c == chain), "chain {chain}");
        }
    }

    /// Chain 17, cut by `deploy/cut-chain17-genesis.sh` with the v0.6.3 release binary from a
    /// snapshot of chain 16 at height 30 191 (2026-09-29 03:03 UTC): the first split-authorisation
    /// chain — bundle guest v3 and `hc_auth`, the three-proof block rule (4 MiB proofs, 20 MiB
    /// blocks), chain 16's 26 validators, its bridge state (set 1, burn sequence 7, the replay
    /// floors at the snapshot's next sequences) and its zUSD, plus the RAND the operator's wallets
    /// held. `deploy/genesis-chain17.json` is committed and its hash is pinned in
    /// `node::CHAINS_THIS_BUILD_CANNOT_RUN`: this build is constraint set 11 (Grain constants) and
    /// refuses to run chain 17 — it verifies none of its cs7 proofs — but still names its exact
    /// genesis hash there, so the hash assertion below reads it from that one place (chain 16's
    /// test, the same way since v0.6.3).
    #[test]
    fn chain_17s_genesis_file_is_refused_by_this_build() {
        let chain_17_hash = node::CHAINS_THIS_BUILD_CANNOT_RUN
            .iter()
            .find(|(chain, _, _)| *chain == 17)
            .map(|(_, hash, _)| *hash)
            .expect("chain 17 is pinned in CHAINS_THIS_BUILD_CANNOT_RUN");
        assert_eq!(chain_17_hash, "d1afefc3dd68f73e3799aa0803b692d0e6a5c7c27d228bdeb3d06cdf4027e7ff");
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain17.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(committed).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 17);
        assert_eq!(gen.consensus_domain, Some(1));
        assert_eq!(gen.hardening_v6, Some(true));
        assert_eq!(gen.hc_bundle, "60af094acfe65d85fdb18fb3d06cf9085dcf28c96e59e87f1ee527226e6e3fce", "the v3 bundle guest, at constraint set 7's digest");
        assert_eq!(gen.hc_auth.as_deref(), Some("1e4e347f44cf86750b30a9a4bdf9ec9256efe353d4ff8017451eca7d195639c1"), "the auth guest");
        assert_eq!(gen.max_proof_bytes, Some(4 << 20), "three proofs per transaction fit a 20 MiB block");
        assert_eq!(gen.max_block_bytes, Some(20 << 20));
        assert_eq!(gen.validators.len(), 26, "chain 16's register, carried");
        assert_eq!(gen.alloc.len(), 7, "six RAND allocs (shielded-1..5, the relayer) and the zUSD note");
        let bridge = gen.bridge.as_ref().expect("the bridge section");
        assert_eq!(bridge.burn_sequence, Some(7));
        let e = refused_as_an_earlier_constraint_set(&gen, 7);
        assert!(e.contains(chain_17_hash), "{e}");
    }

    /// The committed chain-18 genesis (LIVE 2026-09-29 04:56 UTC, cut by `deploy/cut-chain18-genesis.sh`
    /// from chain 17 at height 5 604 on the v0.6.7-rc1 build) builds chain 18: the hash the fleet runs,
    /// the gas section (Phase 1 prices 100/800, the bundle pin, the Phase 2 controller), the memo on,
    /// and — since constraint set 9 (the MODQ chip) — a build refuses it; under set 11 the file no
    /// longer builds, and is refused by chain id.
    #[test]
    fn chain_18s_genesis_file_is_refused_by_this_build() {
        let chain_18_hash = "a7cb020cc99a33c83fc38cfa0ec1db357f67fbf8b6dab13ab1d9812280b4da76";
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain18.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(committed).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 18);
        assert_eq!(gen.consensus_domain, Some(1));
        assert_eq!(gen.hardening_v6, Some(true));
        assert_eq!(gen.hc_bundle, "60af094acfe65d85fdb18fb3d06cf9085dcf28c96e59e87f1ee527226e6e3fce", "the v3 bundle guest, as chain 17");
        assert_eq!(gen.hc_auth.as_deref(), Some("1e4e347f44cf86750b30a9a4bdf9ec9256efe353d4ff8017451eca7d195639c1"), "the auth guest");
        assert_eq!(gen.max_proof_bytes, Some(4 << 20));
        assert_eq!(gen.max_block_bytes, Some(20 << 20));
        assert_eq!(gen.envelope_bytes, Some(1860), "the encrypted memo is on");
        assert!(gen.aggregation.is_none(), "no aggregation beside gas.dynamic");
        assert_eq!(gen.validators.len(), 26, "chain 17's register, carried");
        assert_eq!(gen.alloc.len(), 7, "six RAND allocs (shielded-1..5, the relayer) and the zUSD note");
        let gas = gen.gas.as_ref().expect("the gas section");
        assert_eq!(gas.gas_price, 100);
        assert_eq!(gas.byte_price, 800);
        // Set 8's gas_max(14, 0, 0); set 11's (the pin every new chain carries) is 22 527.
        assert_eq!(gas.bundle_gas_limit, 20_479);
        assert_ne!(gas.bundle_gas_limit, randprotocol_core::gas::bundle_gas_limit_pin());
        let dynamic = gas.dynamic.as_ref().expect("the Phase 2 controller");
        assert_eq!(dynamic.target_block_bytes, 10_485_760, "half the 20 MiB block cap");
        assert_eq!(dynamic.target_block_gas, 262_144);
        assert_eq!(dynamic.adjust_bps, 1250);
        let bridge = gen.bridge.as_ref().expect("the bridge section");
        assert_eq!(bridge.burn_sequence, Some(7));
        let e = refused_as_an_earlier_constraint_set(&gen, 8);
        assert!(e.contains(chain_18_hash), "{e}");
    }

    /// Chain 19, live 2026-10-01 03:43 UTC: a pure re-genesis of chain 18 on v0.6.7 (the
    /// redeployed bridge endpoints as its emitters). This build must still compute its hash, and
    /// refuses it (constraint set 8's proofs; this build is set 9): none of the audit-v6 genesis fields (`testnet`, `binding_domain`, `bridge.rotation`,
    /// `proof_window_blocks`, the staking and vesting additions) is in its file, and it carries a
    /// faucet beside a bridge without the `testnet` marker, so its id is grandfathered
    /// (`FAUCET_BESIDE_BRIDGE_CHAIN_IDS`).
    #[test]
    fn chain_19s_genesis_file_is_refused_by_this_build() {
        let chain_19_hash = "a3defc937d561d4beb1df9a08c9cb87a3dc32dadbfc2d1814ab6f627b0a2228a";
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain19.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(committed).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 19);
        assert!(gen.faucet && gen.bridge.is_some() && gen.testnet.is_none(), "chain 18's shape, no marker");
        assert!(gen.binding_domain.is_none() && gen.proof_window_blocks.is_none(), "no audit-v6 genesis field");
        assert_eq!(gen.envelope_bytes, Some(1860), "the encrypted memo is on");
        assert_eq!(gen.hc_bundle, "60af094acfe65d85fdb18fb3d06cf9085dcf28c96e59e87f1ee527226e6e3fce", "the v3 bundle guest");
        let e = refused_as_an_earlier_constraint_set(&gen, 8);
        assert!(e.contains(chain_19_hash), "{e}");
    }

    /// Chain 20, live 2026-10-01 06:17 UTC on v0.6.8: chain 19's shape plus every audit-v6 genesis
    /// field at its recommended value, RPL-2's `program_state` and the zUSD bridge fees. Refused by
    /// this build (constraint set 11), by chain id: the file no longer builds.
    #[test]
    fn chain_20s_genesis_file_is_refused_by_this_build() {
        let chain_20_hash = "6210cf071a390d7ac61d8cbea5dd9d139d1a493a862b54a45a498f36af2d5135";
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain20.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(committed).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 20);
        assert_eq!(gen.testnet, Some(true));
        assert_eq!(gen.binding_domain, Some(1));
        assert_eq!(gen.proof_window_blocks, Some(1024));
        let fees = gen.bridge.as_ref().and_then(|b| b.fees.as_ref()).expect("the zUSD bridge fees");
        assert_eq!((fees.mint_bps, fees.burn_bps), (10, 10));
        let e = refused_as_an_earlier_constraint_set(&gen, 8);
        assert!(e.contains(chain_20_hash), "{e}");
    }

    /// Chain 21, live 2026-10-12 10:31 UTC on v0.8.0: chain 20's shape plus the `perps` section
    /// (BTC-PERP on zUSD) and `multisig`. Audit v10 added optional fields to the perps section
    /// (`bound_payouts`, `initial_collateral`, …) that the committed file does not set, so the
    /// file must still build to the hash the fleet runs on — `PerpsConfig::commit_bytes` binds
    /// the new fields only when set — on the v0.8.6 line, which runs it. This build (constraint set
    /// 11) refuses the file by chain id; a rewrite still adds none of the fields.
    #[test]
    fn chain_21s_genesis_file_rewrites_as_cut() {
        let chain_21_hash = "ca76c2766ed6090ac6ba5dad86b724dd5d2b80c0edfaed287cd8b129e663ca9a";
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain21.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(committed).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 21);
        let perps = gen.perps.as_ref().expect("the perps section");
        assert_eq!((perps.max_tier, perps.max_block_inputs, perps.max_window_blocks), (18, 24, 64));
        assert_eq!(perps.collateral_asset, 1, "zUSD");
        assert!(!perps.bound_payouts && perps.initial_collateral == 0, "the audit-v10 fields are unset in the file");
        let e = refused_as_an_earlier_constraint_set(&gen, 9);
        assert!(e.contains(chain_21_hash), "{e}");
        // Rewriting the file adds none of the audit-v10 fields (v0.8.0 reads its sections with
        // `deny_unknown_fields`), and the rewrite hashes as cut.
        let rewrite = gen.to_json();
        for f in [
            "bound_payouts",
            "initial_collateral",
            "sparse_windows",
            "max_window_heights",
            "engine_program_log_height",
            "max_pending_digests",
            "refuse_panics",
            "max_accounts",
            "reference_block_window",
        ] {
            assert!(!rewrite.contains(f), "a rewrite of chain 21's file adds `{f}`");
        }
        // The rewrite is the same file (its hash, the cut's, is the v0.8.6 line's to reproduce).
        assert_eq!(Genesis::from_json(&rewrite).unwrap().to_json(), rewrite, "the rewrite round-trips");
    }

    /// This build is constraint set 11 (Grain constants; 9 the MODQ chip; set 8, the gas meter, ran chains 18-20): every verifier key moved again, so
    /// no proof chain 16 (constraint set 7, v0.6.1) committed verifies here. Chain 16 pins the v2
    /// guest, which this build still carries, so the `hc_bundle` check alone would let this binary
    /// start on chain 16 — and its startup replay (or a `verify --repair`) would then refuse, and
    /// truncate, the chain's own history. The guard names the chain, its set and the archive risk.
    #[test]
    fn a_constraint_set_8_build_refuses_chain_16() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain16.json");
        let gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let e = refused_as_an_earlier_constraint_set(&gen, 7);
        assert!(e.contains("20925ae63cfa6e6c96f3ff369486ead8ea04821fec026a55df9e2893f3d53005"), "{e}");
    }

    /// Chain 16, cut by `deploy/cut-chain16-genesis.sh` with the v0.6.1 release binary: every
    /// genesis-gated field chain 15 lacks is present and builds — `staking.faucet_minters`, C15-1's
    /// `bridge.min_inbound_sequence`, `hardening_v6` and the v2 bundle guest — beside chain 15's
    /// custody, carried at genesis. `deploy/genesis-chain16.json` is committed and its hash is
    /// pinned in `node::CHAINS_THIS_BUILD_CANNOT_RUN` (this build refuses to run chain 16, but
    /// still names its exact genesis hash there), so the hash assertion below reads it from that
    /// one place rather than duplicating the literal. `CHAIN16_GENESIS=<a dry-run cut> cargo test
    /// … --ignored` still checks the structure of any other cut (the hash assertion is skipped).
    #[test]
    fn chain_16s_genesis_file_is_refused_by_this_build() {
        let chain_16_hash = node::CHAINS_THIS_BUILD_CANNOT_RUN
            .iter()
            .find(|(chain, _, _)| *chain == 16)
            .map(|(_, hash, _)| *hash)
            .expect("chain 16 is pinned in CHAINS_THIS_BUILD_CANNOT_RUN");
        let committed = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain16.json");
        let path = std::env::var("CHAIN16_GENESIS").unwrap_or_else(|_| committed.to_string());
        let gen = Genesis::from_json(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(gen.chain_id, 16);
        assert_eq!(gen.consensus_domain, Some(1));
        assert_eq!(gen.hardening_v6, Some(true), "the v0.6 rules are validity rules on chain 16");
        assert!(gen.aggregation.is_none() && gen.vesting.is_none() && gen.envelope_bytes.is_none());
        assert_eq!(gen.validators.len(), 26, "chain 15's eighteen genesis validators and the eight it bonded");
        assert!(gen.validators.iter().all(|v| v.stake == u128::from(1000 * UNITS_PER_RAND)));
        let chain15 = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain15.json");
        let g15 = Genesis::from_json(&std::fs::read_to_string(chain15).unwrap()).unwrap();
        assert!(g15.validators.iter().all(|v| gen.validators.iter().any(|w| w.public_key == v.public_key)));
        assert_ne!(gen.hc_bundle, g15.hc_bundle, "chain 16 pins the v2 guest, not chain 15's v1");
        let staking = gen.staking.as_ref().expect("a staking section");
        let minters = staking.faucet_minters.as_ref().expect("LEDGER-1's minter list");
        assert!(!minters.is_empty());
        assert_eq!(staking.faucet_recipients, g15.staking.as_ref().unwrap().faucet_recipients);
        let bridge = gen.bridge.as_ref().expect("chain 16 is bridged");
        let floor = bridge.min_inbound_sequence.as_ref().expect("C15-1's replay floor");
        assert!(!floor.is_empty() && floor.values().all(|&f| f > 0));
        // Σ carried zUSD == Σ locked: the custody chain 15 leaves behind, as notes at genesis.
        let locked: u64 = gen.tokens.as_ref().unwrap().tokens[0].backings.iter().map(|b| b.locked.unwrap_or(0)).sum();
        let notes: u64 = gen.alloc.iter().filter(|n| n.opening.as_ref().is_some_and(|o| o.asset == 1)).map(|n| n.amount).sum();
        assert!(locked > 0);
        assert_eq!(notes, locked);
        if std::env::var("CHAIN16_GENESIS").is_err() {
            let e = refused_as_an_earlier_constraint_set(&gen, 7);
            assert!(e.contains(chain_16_hash), "{e}");
        }
    }

    /// Chain 15's genesis custody, end to end on the real chain-14 file: chain 14's zUSD listed
    /// at genesis (same name, symbol and salt, so the same asset id), 9 USDT locked on Tron and 1
    /// on Solana, and one ten-zUSD note written by `rand-node alloc-note --asset 1` — which the
    /// owner's wallet opens, at asset 1, from the envelope alone, exactly as a scan does.
    #[test]
    fn an_alloc_note_of_zusd_builds_on_chain_14s_file_and_its_owner_opens_it() {
        use randprotocol_core::genesis::{GenesisBacking, GenesisToken};
        let cli = Cli::try_parse_from(["rand-node", "alloc-note", "--to", "rand1x", "--amount", "10", "--asset", "1"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::AllocNote { asset: 1, .. }));

        let payee = SpendKey([0x15; 8]);
        let to = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        // `--amount 10 --asset 1` is ten zUSD at the token's eight decimals, not RAND's nine.
        let units = alloc_note_units("10", 1).unwrap();
        assert_eq!(units, 1_000_000_000, "10 zUSD is 10^9 units at eight decimals");
        assert_eq!(alloc_note_units("10", 0).unwrap(), 10 * UNITS_PER_RAND);
        assert!(alloc_note_units("0.000000001", 1).is_err(), "a ninth decimal does not exist on zUSD");
        let note = alloc_note(&to.to_string(), units, 1, EnvelopeFormat::Legacy).unwrap();
        assert_eq!(note.opening.as_ref().unwrap().asset, 1);

        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/genesis-chain14.json");
        let mut gen = Genesis::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        let hex32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let coins: [(u16, &str, u8, Option<u64>); 7] = [
            (2, "000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7", 6, None),
            (2, "000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6, None),
            (3, "00000000000000000000000055d398326f99059ff775485246999027b3197955", 18, None),
            (3, "0000000000000000000000008ac76a51cc950d9822d68b83fe1ad97b32cd580d", 18, None),
            (4, "000000000000000000000000a614f803b6fd780986a42c78ec9c7f77e6ded13c", 6, Some(900_000_000)),
            (5, "ce010e60afedb22717bd63192f54145a3f965a33bb82d2c7029eb2ce1e208264", 6, Some(100_000_000)),
            (5, "c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61", 6, None),
        ];
        gen.tokens.as_mut().unwrap().tokens = vec![GenesisToken {
            name: "Shielded USD".into(),
            symbol: "zUSD".into(),
            salt: hex32("27e77272ee77a47a6b66a62f3452dac66e681c79be6750d5e236e99f0d1e1d60"),
            backings: coins
                .iter()
                .map(|&(chain, token, decimals, locked)| GenesisBacking { chain, token: hex32(token), decimals, locked })
                .collect(),
        }];
        // Chain 14's own notes are set 6's commitments, which do not open under constraint set
        // 11: the new note alone, on the file's every other field.
        gen.alloc = vec![note];
        let executor = node::executor_for_profile(&gen.fri_profile).unwrap();
        let state = gen.build(executor.as_ref()).unwrap();
        let z = state.ledger.tokens().unwrap().get(1).unwrap();
        assert_eq!(z.id.to_hex(), "32e5ab28c782c663e14da2650a3feb12f16a12db85599f4f62dc169d26f37b1f");
        assert_eq!(z.total_supply, 1_000_000_000);
        assert!(state.ledger.tokens().unwrap().backing_invariant_holds());

        let (cm, envelope, amount) = state.notes.last().unwrap();
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
            .open_as_receiver(*cm, &payee.viewing_key())
            .expect("the owner opens its genesis zUSD note");
        assert_eq!((opened.asset, opened.amount, *amount), (1, 1_000_000_000, 1_000_000_000));
    }

    /// `rand-node genesis --max-program-words N` writes the field; without the flag the file has
    /// no such field at all.
    #[test]
    fn the_genesis_command_takes_max_program_words() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["rand-node", "genesis", "--validator", "k,1000,p"];
            args.extend_from_slice(extra);
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Genesis { max_program_words, .. } => max_program_words,
                _ => unreachable!(),
            }
        };
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--max-program-words", "65535"]), Some(65_535));
        let mut g = pinned_genesis();
        g.max_program_words = Some(65_535);
        let built = g.build(&ZkExecutor::new(FriProfile::Test)).unwrap();
        assert_eq!(built.ledger.max_program_words(), 65_535);
        assert_ne!(built.hash(), pinned_genesis().build(&ZkExecutor::new(FriProfile::Test)).unwrap().hash());
    }

    /// `rand-node genesis` takes the four call-limits flags; each writes its field, and without
    /// them the file has none of them.
    #[test]
    fn the_genesis_command_takes_the_call_limits() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["rand-node", "genesis", "--validator", "k,1000,p"];
            args.extend_from_slice(extra);
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Genesis { max_proof_bytes, max_block_bytes, max_call_envelope_bytes, max_program_public_words, .. } => {
                    (max_proof_bytes, max_block_bytes, max_call_envelope_bytes, max_program_public_words)
                }
                _ => unreachable!(),
            }
        };
        assert_eq!(parse(&[]), (None, None, None, None));
        let chain13 = parse(&[
            "--max-proof-bytes",
            "8388608",
            "--max-block-bytes",
            "20971520",
            "--max-call-envelope-bytes",
            "65536",
            "--max-program-public-words",
            "32768",
        ]);
        assert_eq!(chain13, (Some(8 << 20), Some(20 << 20), Some(65_536), Some(32_768)));
        let mut g = pinned_genesis();
        (g.max_proof_bytes, g.max_block_bytes, g.max_call_envelope_bytes, g.max_program_public_words) = chain13;
        let json = g.to_json();
        assert!(json.contains("\"max_proof_bytes\": 8388608"));
        assert!(json.contains("\"max_block_bytes\": 20971520"));
        assert!(json.contains("\"max_call_envelope_bytes\": 65536"));
        assert!(json.contains("\"max_program_public_words\": 32768"));
        let built = g.build(&ZkExecutor::new(FriProfile::Test)).unwrap();
        assert_eq!(built.ledger.max_proof_bytes(), 8 << 20);
        assert_eq!(built.ledger.max_block_bytes(), 20 << 20);
        assert_eq!(built.ledger.max_call_envelope_bytes(), 65_536);
        assert_eq!(built.ledger.max_program_public_words(), 32_768);
        assert_ne!(built.hash(), pinned_genesis().build(&ZkExecutor::new(FriProfile::Test)).unwrap().hash());
    }

    /// `--bundle-gas-limit`'s default is what every real hidden-asset bundle proof declares:
    /// `gas_max(14, 0, 0)` = 20 479 (the absorb term included), not the bare cycle budget 16 383
    /// — a genesis cut at 16 383 would refuse every bundle.
    #[test]
    fn the_bundle_gas_limit_defaults_to_the_bundle_guests_ceiling() {
        assert_eq!(bundle_gas_limit_or_default(None), randprotocol_core::gas::gas_max(14, 0, 0));
        assert_eq!(bundle_gas_limit_or_default(None), 22_527);
        // Any other value passes the flag through and is refused when the genesis is built
        // (final-review I3), which `rand-node genesis` does before it writes the file.
        assert_eq!(bundle_gas_limit_or_default(Some(7)), 7);
        for bad in [7, 16_383, 22_526] {
            let mut g = pinned_genesis();
            g.gas = Some(randprotocol_core::gas::GasConfig {
                gas_price: 100,
                byte_price: 800,
                bundle_gas_limit: bundle_gas_limit_or_default(Some(bad)),
                metering: randprotocol_core::gas::GasMetering::Circuit,
                dynamic: None,
            });
            let e = g.build(&ZkExecutor::new(FriProfile::Test)).expect_err("refused").to_string();
            assert!(e.contains("bundle_gas_limit") && e.contains("22527"), "{e}");
        }
    }

    /// `rand-node genesis` takes the four gas flags (design 2026-09-28 §4.2, §4.3, §7.1); the
    /// section is written only when `--gas-price` is given, and `--gas-dynamic` sets the
    /// controller's floors to the section's own starting prices.
    #[test]
    fn the_genesis_command_takes_the_gas_flags() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["rand-node", "genesis", "--validator", "k,1000,p"];
            args.extend_from_slice(extra);
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Genesis { gas_price, byte_price, bundle_gas_limit, gas_dynamic, .. } => {
                    (gas_price, byte_price, bundle_gas_limit, gas_dynamic)
                }
                _ => unreachable!(),
            }
        };
        // Audit v6, POOL-2: the two ceilings and the byte load ride `--gas-dynamic`.
        let section = |extra: &[&str]| {
            let mut args = vec!["rand-node", "genesis", "--validator", "k,1000,p"];
            args.extend_from_slice(extra);
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Genesis { gas_price, byte_price, bundle_gas_limit, gas_dynamic, max_gas_price, max_byte_price, gas_byte_load, .. } => {
                    gas_section(
                        gas_price,
                        byte_price,
                        bundle_gas_limit,
                        gas_dynamic.as_deref(),
                        DynamicExtras { max_gas_price, max_byte_price, byte_load: gas_byte_load.as_deref() },
                    )
                }
                _ => unreachable!(),
            }
        };
        let capped = section(&["--gas-price", "100", "--gas-dynamic", "10485760,262144,1250", "--max-gas-price", "1000", "--max-byte-price", "80000", "--gas-byte-load", "paying"])
            .unwrap()
            .unwrap();
        let d = capped.dynamic.unwrap();
        assert_eq!((d.max_gas_price, d.max_byte_price, d.byte_load), (Some(1_000), Some(80_000), Some(randprotocol_core::gas::ByteLoad::Paying)));
        let plain = section(&["--gas-price", "100", "--gas-dynamic", "10485760,262144,1250"]).unwrap().unwrap().dynamic.unwrap();
        assert_eq!((plain.max_gas_price, plain.max_byte_price, plain.byte_load), (None, None, None), "chain 18's shape without the flags");
        for extra in [&["--max-gas-price", "1000"][..], &["--max-byte-price", "9"], &["--gas-byte-load", "paying"]] {
            let mut args = vec!["--gas-price", "100"];
            args.extend_from_slice(extra);
            let err = section(&args).unwrap_err().to_string();
            assert!(err.contains("without --gas-dynamic"), "{err}");
        }
        assert!(section(&["--gas-price", "100", "--gas-dynamic", "1,1,1250", "--gas-byte-load", "all"]).unwrap_err().to_string().contains("only `paying`"));
        assert_eq!(parse(&[]), (None, None, None, None));
        assert_eq!(
            parse(&["--gas-price", "100", "--byte-price", "800", "--bundle-gas-limit", "22527"]),
            (Some(100), Some(800), Some(22_527), None)
        );
        assert_eq!(
            parse(&["--gas-price", "100", "--gas-dynamic", "10485760,262144,1250"]).3,
            Some("10485760,262144,1250".to_string())
        );

        // Without any gas flag no section is written: chain 15's shape, byte-for-byte (and any of
        // the other three without `--gas-price` is refused: `a_gas_flag_without_gas_price_is_refused`).
        let g = pinned_genesis();
        assert!(g.gas.is_none());
        assert!(!g.to_json().contains("\"gas\""));

        // With `--gas-price`, byte_price and bundle_gas_limit take their CLI values (or the
        // documented defaults), metering is "circuit", and gas_dynamic's three numbers plus the
        // starting prices as floors build the `dynamic` sub-section.
        let mut with_gas = pinned_genesis();
        with_gas.gas = Some(randprotocol_core::gas::GasConfig {
            gas_price: 100,
            byte_price: 800,
            bundle_gas_limit: 22_527,
            metering: randprotocol_core::gas::GasMetering::Circuit,
            dynamic: Some(randprotocol_core::gas::DynamicGas {
                target_block_bytes: 2_097_152,
                target_block_gas: 262_144,
                adjust_bps: 1250,
                min_gas_price: 100,
                min_byte_price: 800,
                max_gas_price: None,
                max_byte_price: None,
                byte_load: None,
            }),
        });
        let json = with_gas.to_json();
        assert!(json.contains("\"gas_price\": \"100\""));
        assert!(json.contains("\"metering\": \"circuit\""));
        let built = with_gas.build(&ZkExecutor::new(FriProfile::Test)).unwrap();
        assert_eq!(built.ledger.gas().unwrap().bundle_gas_limit, 22_527);
        assert_ne!(built.hash(), pinned_genesis().build(&ZkExecutor::new(FriProfile::Test)).unwrap().hash());
    }

    /// Final-review minor 4: `--byte-price`, `--bundle-gas-limit` or `--gas-dynamic` without
    /// `--gas-price` is an error naming the flag, not a genesis silently cut with no gas section.
    #[test]
    fn a_gas_flag_without_gas_price_is_refused() {
        assert_eq!(gas_section(None, None, None, None, DynamicExtras::default()).unwrap(), None, "no flags: no section");
        for (byte_price, bundle, dynamic, flag) in [
            (Some(800), None, None, "--byte-price"),
            (None, Some(22_527), None, "--bundle-gas-limit"),
            (None, None, Some("10485760,262144,1250"), "--gas-dynamic"),
        ] {
            let e = gas_section(None, byte_price, bundle, dynamic, DynamicExtras::default()).expect_err(&format!("{flag} alone must be refused")).to_string();
            assert!(e.contains(flag) && e.contains("--gas-price"), "{e}");
        }
        let with = gas_section(Some(100), Some(800), None, Some("10485760,262144,1250"), DynamicExtras::default()).unwrap().unwrap();
        assert_eq!(with.bundle_gas_limit, 22_527);
        assert_eq!(with.dynamic.unwrap().target_block_bytes, 10_485_760);
    }

    /// `rand-node alloc-note --envelope-bytes 1860` seals its note at exactly 1 860 bytes — the
    /// size a genesis carrying `envelope_bytes` demands of every alloc note — and without the
    /// flag at the legacy size (final review B4). The owner opens it either way.
    #[test]
    fn alloc_note_with_envelope_bytes_seals_at_1860() {
        use randprotocol_core::notes::MEMO_ENVELOPE_BYTES;
        let cli = Cli::try_parse_from(["rand-node", "alloc-note", "--to", "rand1x", "--amount", "5", "--envelope-bytes", "1860"]).unwrap();
        let Cmd::AllocNote { envelope_bytes, .. } = cli.cmd else { unreachable!() };
        assert_eq!(envelope_bytes, Some(1860));
        let payee = SpendKey([0x16; 8]);
        let to = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        for (flag, len) in [(Some(1860u32), MEMO_ENVELOPE_BYTES), (None, 1348)] {
            let note = alloc_note_cmd(&to.to_string(), "5", 0, flag).unwrap();
            let envelope = note.envelope.to_envelope().unwrap();
            assert_eq!(envelope.len(), len, "--envelope-bytes {flag:?}");
            let cm = randprotocol_core::notes::word8_from_hex(&note.cm).unwrap();
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .expect("the owner opens it");
            assert_eq!(opened.amount, 5 * UNITS_PER_RAND);
        }
    }

    /// A node-sealed withdraw/payout note (`withdraw`, `aggregator withdraw`, `aggregate`) on a
    /// chain whose genesis sets `envelope_bytes` is sealed at exactly 1 860 bytes — the ledger
    /// refuses any other size there — carries no memo, and still opens for the payee.
    #[test]
    fn a_node_sealed_withdraw_note_in_the_memo_format_is_1860_bytes() {
        use randprotocol_core::notes::MEMO_ENVELOPE_BYTES;
        let payee = SpendKey([0x17; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let (note, envelope) = sealed_withdraw_note(&payout, 3 * UNITS_PER_RAND, 2026, EnvelopeFormat::Memo).unwrap();
        assert_eq!(envelope.len(), MEMO_ENVELOPE_BYTES);
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&envelope)
            .open_as_receiver(note.commitment(), &payee.viewing_key())
            .expect("the payout wallet opens it");
        assert_eq!(opened, note);
    }

    /// `rand-node genesis --envelope-bytes 1860` writes the field, and reaches the `--alloc`
    /// loop before it seals a single note (task 6): every alloc note comes out exactly that
    /// long, or `Genesis::build` refuses it (`AllocEnvelopeSize`) rather than cut a file whose
    /// own notes disagree with its declared shape.
    #[test]
    fn the_genesis_command_takes_envelope_bytes_and_seals_allocs_at_it() {
        let parse = |extra: &[&str]| {
            let mut args = vec!["rand-node", "genesis", "--validator", "k,1000,p"];
            args.extend_from_slice(extra);
            match Cli::try_parse_from(args).unwrap().cmd {
                Cmd::Genesis { envelope_bytes, .. } => envelope_bytes,
                _ => unreachable!(),
            }
        };
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--envelope-bytes", "1860"]), Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES as u32));

        let mut g = pinned_genesis();
        g.envelope_bytes = Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES as u32);
        let addr = pinned_payee().to_string();
        g.alloc = vec![deposit_note(&addr, 5, EnvelopeFormat::for_chain(g.envelope_bytes)).unwrap()];
        let built = g.build(&ZkExecutor::new(FriProfile::Test)).unwrap();
        assert_eq!(built.ledger.envelope_bytes(), Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES));
        assert_eq!(built.notes[0].1.len(), randprotocol_core::notes::MEMO_ENVELOPE_BYTES);
        assert!(g.to_json().contains("\"envelope_bytes\": 1860"));

        // Sealing the alloc note in the wrong format (this command's default, before the flag
        // sets the field) is exactly what a stale caller would do, and `Genesis::build` refuses
        // it rather than cut a file whose own note disagrees with its declared shape.
        let mut bad = pinned_genesis();
        bad.envelope_bytes = Some(randprotocol_core::notes::MEMO_ENVELOPE_BYTES as u32);
        bad.alloc = vec![deposit_note(&addr, 5, EnvelopeFormat::Legacy).unwrap()];
        assert!(bad.build(&ZkExecutor::new(FriProfile::Test)).is_err());
    }

    /// The owner of the pinned genesis's one deposit note.
    fn pinned_payee() -> ShieldedAddress {
        randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key())
    }

    /// The exact genesis this test builds, so the pinned hash below has one definition.
    ///
    /// The note's commitment randomness is fixed here rather than drawn, which is the one thing
    /// that separates this from what `Cmd::Genesis` writes: a real genesis note must be
    /// unguessable (see `deposit_note`), and an unguessable note cannot be pinned. Everything
    /// the hash is meant to catch — the bundle guest, the note word layout, the genesis binding
    /// — is unaffected by holding `r` still.
    fn pinned_genesis() -> Genesis {
        let to = pinned_payee();
        let note = Note { pk: to.pk, from: [0; 8], amount: 5 * UNITS_PER_RAND, asset: 0, time: 0, r: [7; 8] };
        Genesis {
            chain_id: 7,
            timestamp_ms: 1_700_000_000_000,
            validators: vec![
                GenesisValidator {
                    public_key: Keypair::from_seed([1; 32]).unwrap().public_key().clone(),
                    stake: MIN_STAKE as u128,
                    payout: pinned_payee().to_string(),
                },
                GenesisValidator {
                    public_key: Keypair::from_seed([2; 32]).unwrap().public_key().clone(),
                    stake: 2 * MIN_STAKE as u128,
                    payout: pinned_payee().to_string(),
                },
            ],
            alloc: vec![seal_deposit(&to, &note, EnvelopeFormat::Legacy).unwrap()],
            faucet: true,
            confidential: true,
            fri_profile: "test".into(),
            hc_bundle: word8_to_hex(&ZkExecutor::hc_bundle()),
            bridge: None,
            tokens: None,
            aggregation: None,
            consensus_domain: None,
            epoch_blocks: randprotocol_core::genesis::EPOCH_BLOCKS_DEFAULT,
            max_program_words: None,
            max_proof_bytes: None,
            max_block_bytes: None,
            max_call_envelope_bytes: None,
            max_program_public_words: None,
            envelope_bytes: None,
            hardening_v6: None,
            hc_auth: None,
            staking: None,
            vesting: None,
            gas: None,
            testnet: None,
            binding_domain: None,
            proof_window_blocks: None,
            program_state: None,
            multisig: None,
            aggregation_tree: None,
            fees: None,
            incremental_nullifier_root: None,
            perps: None,
            hc_auth_multisig: None,
            beacon: None,
        }
    }

    /// A chain's identity, pinned. This hex changes whenever the bundle guest, the note format,
    /// or the genesis binding changes — all three are consensus-breaking, so a diff here is the
    /// intended alarm, not a nuisance. Regenerate it deliberately (print `state.hash()`), and
    /// only together with a chain restart.
    ///
    /// Re-pinned 2026-09-22, with the drift explained: the v0.3-era hash computed as `78390828…`
    /// against the old pin `fb5881c8…`, and the v0.5 chain-14 build computed `69010a43…`. Between
    /// those pins all three alarm categories fired deliberately: the transaction binding
    /// (`rand-tx-bind-1`, v0.5), the hidden-asset bundle guest replacing the two-bundle guest
    /// (`hc_bundle` moves, v0.5 chain 14), and the new genesis sections (tokens, bridge, the call
    /// limits, v0.4/v0.5). Chain 14 was the restart this re-pin rides.
    #[test]
    fn the_genesis_hash_is_pinned() {
        let ex = ZkExecutor::new(FriProfile::Test);
        let state = pinned_genesis().build(&ex).unwrap();
    // Pinned to the chain-14 genesis shape (v0.5.3 re-pin, audit v3 PROC-3). Every move of this
    // hash was deliberate and consensus-breaking: the transaction binding (`rand-tx-bind-1`), the
    // hidden-asset guest replacing the bundle guest (`hc_bundle`), and the v0.4/v0.5 genesis
    // sections (call limits, `tokens`, `bridge`) — before those, S2's register (the validator
    // leaf `rand-validator-leaf-2`, every payout address in the binding, stakes at the minimum).
    // A drift here with no such change in the log is a bug, and a tag is never cut over a red run
    // of this test (docs/deploy.md, "Release rule", audit v4 PROC-3).
    // Constraint set 11 (Grain Poseidon2 constants) moved it once more, `69010a43…` → `24ad1bc2…`:
    // the alloc commitments, the note tree's root and the guest digests are all Poseidon2.
    assert_eq!(state.hash().to_hex(), "24ad1bc2af537f228efcd2a0d60f90c9f70225d5343521f70aa864dfa429fef8");
        // The envelope is resealed on every call and must not move the hash: only the
        // commitment and the amount are bound.
        let again = pinned_genesis().build(&ex).unwrap();
        assert_ne!(again.notes[0].1, state.notes[0].1, "a fresh envelope per build");
        assert_eq!(again.hash(), state.hash());
    }

    /// The one place a note is built outside the chain and then recomputed by it: a withdraw.
    ///
    /// The CLI seals its envelope against a note it constructs itself, and the ledger derives the
    /// commitment it will actually append from the action's public fields. If those two ever
    /// disagree the withdraw still pays — into a note the payee cannot find, because the envelope
    /// beside it opens to a different commitment. So this pins the CLI's note to
    /// `ConfidentialExecutor::note_commitment` field for field, and checks that the payout wallet
    /// really opens it.
    /// A stand-in node for the aggregate pass: one covered bundle 25 over its floor, one
    /// registered aggregator, and a head, a schedule index and a nonce the test moves while the
    /// "prover" runs — the tens of minutes a real rVM prove takes, in which the chain goes on.
    struct MovingNode {
        height: std::cell::Cell<u64>,
        sealed_blocks: std::cell::Cell<u64>,
        nonce: std::cell::Cell<u64>,
        /// The covered bundle's bucketed excess, as `rand_getUnsealed` serves it.
        excess: std::cell::Cell<u64>,
        /// The node's `rand_getLimits` reply, as `RpcClient`'s cache holds it: `{"fee_rules":
        /// null}` (no fee rule on) unless a test sets it, and `None` for a node that predates the
        /// method. Served only through `fee_rules`, as `RpcClient` serves it; the pass's own
        /// `call` of the method is refused (issue #132).
        limits: Option<serde_json::Value>,
        me: randprotocol_core::Address,
        payout: ShieldedAddress,
        raw: randprotocol_core::Transaction,
        /// The watch loop's knobs: `rand_status` calls so far, and which of them (by index from
        /// 0) fail as an RPC hiccup would.
        status_calls: std::cell::Cell<u32>,
        fail_status: fn(u32) -> bool,
        /// Every aggregate submitted; each one commits at once and moves the register nonce on,
        /// as a sealed aggregate does.
        sent: std::cell::RefCell<Vec<randprotocol_core::Transaction>>,
        /// `rand_chainId` answers 7 until this many aggregates are sent, and 8 from then on —
        /// the node restarted onto another chain, the stop-class error that ends a watch test.
        chain_moves_after: Option<usize>,
        /// `rand_getAggregators` leaves this key's row out of this many replies — a registration
        /// submitted but not yet committed — and serves it from then on.
        unregistered_reads: std::cell::Cell<u32>,
        /// The node reports no `binding_domain` for the chain (`require_binding_domain`'s refusal),
        /// as `RpcClient`'s `AggregateNode::binding_domain` raises it.
        binding_refused: bool,
        /// `rand_getRandPrice`'s reply (`fees.usd_subsidy`): `null` unless a test sets it.
        rand_price: serde_json::Value,
        /// Refuse this many submissions for their payout (`PayoutMismatch`), keeping them here.
        refuse_payout: std::cell::Cell<u32>,
        refused: std::cell::RefCell<Vec<randprotocol_core::Transaction>>,
        /// Report this many of the first sent aggregates as evicted (status `unknown`).
        evict: std::cell::Cell<u32>,
        /// The certified-but-uncommitted window: a sent aggregate answers `unknown` for this many
        /// status polls (out of the pool, pruned against the tip, not yet committed) and only
        /// then commits — the register nonce moving at that commit, not at the send.
        uncommitted_polls: std::cell::Cell<u32>,
        status_polls: std::cell::Cell<u32>,
        /// How many bundles `rand_getUnsealed` lists (the first is `raw`, the rest stand-in hashes
        /// whose raw transaction is `raw` too); 1 unless a test sets it.
        unsealed: std::cell::Cell<usize>,
        /// `rand_status.aggregation.tree`: absent unless a test sets it.
        tree: Option<serde_json::Value>,
    }

    impl AggregateNode for MovingNode {
        async fn call(&self, method: &str, _params: serde_json::Value) -> Result<serde_json::Value> {
            use serde_json::json;
            Ok(match method {
                "rand_chainId" => {
                    let moved = self.chain_moves_after.is_some_and(|k| self.sent.borrow().len() >= k);
                    json!(if moved { 8 } else { 7 })
                }
                "rand_status" => {
                    let i = self.status_calls.get();
                    self.status_calls.set(i + 1);
                    if (self.fail_status)(i) {
                        anyhow::bail!("rand_status: connection reset by peer (call {i})");
                    }
                    let mut v = json!({
                    "fri_profile": "test",
                    "height": self.height.get(),
                    "aggregation": {
                        "max_covers": 3,
                        "subsidy_base": "1000",
                        "halving_blocks": 1,
                        "sealed_blocks": self.sealed_blocks.get(),
                    },
                    });
                    if let Some(t) = &self.tree {
                        v["aggregation"]["tree"] = t.clone();
                    }
                    v
                }
                "rand_getUnsealed" => {
                    let limit = _params[1].as_u64().unwrap_or(u64::MAX) as usize;
                    let rows: Vec<serde_json::Value> = (0..self.unsealed.get().min(limit))
                        .map(|i| {
                            let h = if i == 0 { self.raw.hash() } else { randprotocol_core::Hash::digest(&[i as u8]) };
                            json!({ "hash": h.to_hex(), "height": 1, "excess": self.excess.get().to_string() })
                        })
                        .collect();
                    json!({ "bundles": rows, "next_from": null })
                }
                "rand_getRawTransaction" => json!(hex::encode(bincode::serialize(&self.raw).unwrap())),
                "rand_getRandPrice" => self.rand_price.clone(),
                "rand_getLimits" => {
                    anyhow::bail!("the pass reads rand_getLimits only through the cached limits (AggregateNode::fee_rules), never once a pass")
                }
                "rand_getAggregators" if self.unregistered_reads.get() > 0 => {
                    self.unregistered_reads.set(self.unregistered_reads.get() - 1);
                    json!([])
                }
                "rand_getAggregators" => json!([{
                    "address": self.me.to_base58(),
                    "nonce": self.nonce.get(),
                    "payout": self.payout.to_string(),
                    "bond": "100",
                    "unbonding": null,
                }]),
                other => anyhow::bail!("unexpected call {other}"),
            })
        }
        async fn envelope_format(&self, _chain_id: u64) -> Result<EnvelopeFormat> {
            // A chain without `envelope_bytes`, as chains 14 and 15.
            Ok(EnvelopeFormat::for_chain(None))
        }
        async fn fee_rules(&self) -> Result<randprotocol_core::ledger::FeesConfig> {
            // `RpcClient::fee_rules`'s mapping: no method is the default rules, a reply goes
            // through the client's own `fee_rules_of`.
            Ok(self.limits.as_ref().map(randprotocol_client::fee_rules_of).unwrap_or_default())
        }
        async fn binding_domain(&self, chain_id: u64) -> Result<randprotocol_core::BindingDomain> {
            if self.binding_refused {
                return Err(StopError::NoBindingDomain { chain_id }.into());
            }
            // A chain without `binding_domain`, as chains 14 to 19.
            Ok(randprotocol_core::BindingDomain::ChainId)
        }
        async fn send_transaction(&self, tx: &randprotocol_core::Transaction) -> Result<randprotocol_core::Hash> {
            // The next `refuse_payout` submissions are refused as the node refuses a payout the
            // ledger no longer pays — after each, the "chain" moves the schedule on by one sealed
            // block, as a competing aggregate would.
            if self.refuse_payout.get() > 0 {
                self.refuse_payout.set(self.refuse_payout.get() - 1);
                self.refused.borrow_mut().push(tx.clone());
                self.sealed_blocks.set(self.sealed_blocks.get() + 1);
                anyhow::bail!("rand_sendTransaction: aggregation: the aggregate's payout_total is 0, the ledger pays 1: re-seal at the current schedule");
            }
            // An aggregate the stand-in will report evicted never committed: the nonce stays.
            let evicted = (self.sent.borrow().len() as u32) < self.evict.get();
            self.sent.borrow_mut().push(tx.clone());
            // In the certified window the nonce moves when the block commits (`transaction_state`).
            if !evicted && self.uncommitted_polls.get() == 0 {
                self.nonce.set(self.nonce.get() + 1);
            }
            Ok(tx.hash())
        }
        async fn transaction_state(&self, hash: &randprotocol_core::Hash) -> Result<TxState> {
            // The first `evict` sent aggregates are evicted (the node no longer knows them); every
            // other one committed at once, as `send_transaction` says.
            self.status_polls.set(self.status_polls.get() + 1);
            let index = self.sent.borrow().iter().position(|t| &t.hash() == hash);
            if index.is_some() && self.uncommitted_polls.get() > 0 {
                self.uncommitted_polls.set(self.uncommitted_polls.get() - 1);
                if self.uncommitted_polls.get() == 0 {
                    // The block carrying it commits now: the register nonce moves with it.
                    self.nonce.set(self.nonce.get() + 1);
                }
                return Ok(TxState::Unknown);
            }
            Ok(match index {
                Some(i) if (i as u32) < self.evict.get() => TxState::Unknown,
                Some(_) => TxState::Committed(self.height.get() + 1),
                None => TxState::Unknown,
            })
        }
    }

    /// A tree section as `rand_status.aggregation.tree` carries it (the genesis section
    /// verbatim): L = `leaf_size`, `max_depth`, two listed levels.
    fn daemon_tree(leaf_size: u8, max_depth: u8) -> randprotocol_core::ledger::aggregation::TreeConfig {
        use randprotocol_core::ledger::aggregation::{RvmHeights, TreeConfig, TreeStepPin};
        let h = |reduce_log_height| RvmHeights { tier: 19, reg_log_height: 20, ram_log_height: 20, poseidon2_log_height: 15, reduce_log_height };
        let d = randprotocol_core::confidential::StubExecutor.tree_digests_for_tests();
        TreeConfig {
            shape: randprotocol_core::types::DeclaredShape {
                profile: randprotocol_core::types::FriProfile::Test,
                tier: 14,
                program_log_height: 13,
                input_log_height: 12,
                keccak_log_height: 0,
                sha256_log_height: 0,
                public_log_height: 7,
                mem_log_height: 18,
            },
            leaf_size,
            max_depth,
            leaf: RvmHeights { tier: 18, reg_log_height: 19, ram_log_height: 19, poseidon2_log_height: 14, reduce_log_height: 16 },
            // The stub executor's rebuild (`tree_digests_for_tests`), so the daemon's own pin
            // check (review m7) passes over the stub.
            vk_leaf: d.vk_leaf,
            steps: vec![
                TreeStepPin { heights: h(16), program_digest: d.steps[0].0, key: d.steps[0].1 },
                TreeStepPin { heights: h(17), program_digest: d.steps[1].0, key: d.steps[1].1 },
            ],
        }
    }

    /// Constraint set 9 / circuits Task 9b: the aggregator's cover assembly refuses a work row
    /// whose bundle proof declares a modq table, before any rVM work (`prove_aggregate` and
    /// `prove_tree_aggregate` both decode through `decode_inner_proofs`), and still decodes a
    /// chip-free one.
    #[test]
    fn the_aggregators_cover_assembly_refuses_a_modq_bearing_inner_proof() {
        use randprotocol_zkvm::machine::{Machine, ProveOptions, Tier};
        let program = randprotocol_zkvm::executor::fixtures::one_modq_ntt_program();
        let (modq, _) = Machine::new(FriProfile::Test).prove_with_options(&program, &[], &[], Some(Tier(10)), ProveOptions::default()).unwrap();
        assert_eq!(modq.modq_log_height, 10);
        let err = decode_inner_proofs(&[modq.to_bytes()]).err().expect("refused").to_string();
        assert!(err.contains(randprotocol_node::agg_executor::INNER_MODQ_REFUSAL), "{err}");
        let err = prove_aggregate(FriProfile::Test, &[modq.to_bytes()], &[0; 8]).unwrap_err().to_string();
        assert!(err.contains(randprotocol_node::agg_executor::INNER_MODQ_REFUSAL), "flat: {err}");
        // Constraint set 11: a covered inner proof declares its tier's full poseidon2 height; a
        // proof at the minimal height is refused by name, one at the full height decodes.
        let (short, _) = Machine::new(FriProfile::Test).prove(&randprotocol_zkvm::guests::fib(10), &[], &[], None).unwrap();
        assert_ne!(short.poseidon2_log_height, short.tier.max_poseidon2_log_height());
        let err = decode_inner_proofs(&[short.to_bytes()]).err().expect("refused").to_string();
        assert!(err.contains(randprotocol_node::agg_executor::INNER_POSEIDON2_REFUSAL), "{err}");
        let full = ProveOptions { poseidon2_log_height: Some(Tier(10).max_poseidon2_log_height()), ..ProveOptions::default() };
        let (plain, _) = Machine::new(FriProfile::Test).prove_with_options(&randprotocol_zkvm::guests::fib(10), &[], &[], Some(Tier(10)), full).unwrap();
        assert_eq!(decode_inner_proofs(&[plain.to_bytes()]).unwrap().len(), 1);
    }

    /// `--layout tree`'s selection (spec §2's layout rule): the largest whole tree, `L·2^d` for
    /// the deepest `1 ≤ d ≤ max_depth` the unsealed list fills, and nothing under `2L`.
    #[test]
    fn the_tree_cover_count_is_the_largest_whole_tree() {
        let t = daemon_tree(1, 2);
        for (have, want) in [(0, None), (1, None), (2, Some(2)), (3, Some(2)), (4, Some(4)), (5, Some(4)), (100, Some(4))] {
            assert_eq!(tree_cover_count(have, &t), want, "{have} unsealed, L = 1, max_depth 2");
        }
        let t = daemon_tree(2, 3);
        for (have, want) in [(3, None), (4, Some(4)), (7, Some(4)), (8, Some(8)), (15, Some(8)), (16, Some(16)), (99, Some(16))] {
            assert_eq!(tree_cover_count(have, &t), want, "{have} unsealed, L = 2, max_depth 3");
        }
    }

    /// `aggregate --layout tree`'s pass: five unsealed at L = 1, max_depth 2 take four covers (a
    /// depth-2 tree), the prove is handed the four stored proofs and the section, and the action
    /// carries `layout: Tree` signed under the tree domain (never the flat one). Fewer than 2L
    /// unsealed is nothing to do; a node with no tree section is a named error at start.
    #[tokio::test]
    async fn a_tree_pass_takes_a_whole_tree_and_signs_under_the_tree_domain() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout.clone());
        let t = daemon_tree(1, 2);
        node.tree = Some(serde_json::to_value(randprotocol_node::rpc::TreeStatus::of(&t)).unwrap());
        node.unsealed.set(5);
        let stub = randprotocol_core::confidential::StubExecutor;
        let read = daemon_tree_of(&node, &stub).await.expect("the node serves the section, and this build reproduces it");
        assert_eq!(read, t, "rand_status.aggregation.tree reads back as the section");
        let tx = aggregate_pass_tree(&node, &kp, 7, &t, |profile, raw, binding| {
            assert_eq!(profile, FriProfile::Test);
            assert_eq!(raw.len(), 4, "L·2^2 = 4 of the five unsealed");
            assert_eq!(binding, &randprotocol_core::types::actions::aggregate_binding(7, &kp.address(), 0));
            Ok(b"the tree root".to_vec())
        })
        .await
        .unwrap()
        .expect("a whole tree to cover");
        let randprotocol_core::Action::Aggregate { covers, nonce, time, r, envelope, proof, signature, payout_total, layout, .. } = &tx.action else {
            panic!("not an aggregate: {tx:?}")
        };
        assert_eq!(covers.len(), 4);
        assert_eq!(*layout, randprotocol_core::types::AggregateLayout::Tree);
        let hash_at = |layout| {
            randprotocol_core::BindingDomain::ChainId.aggregate_signing_hash_at(
                layout,
                7,
                *nonce,
                *time,
                r,
                covers,
                &randprotocol_core::Hash::digest(proof),
                &randprotocol_core::types::actions::envelope_digest(envelope),
                *payout_total,
            )
        };
        assert!(kp.public_key().verify(hash_at(randprotocol_core::types::AggregateLayout::Tree).as_bytes(), signature), "signed under the tree domain");
        assert!(!kp.public_key().verify(hash_at(randprotocol_core::types::AggregateLayout::Flat).as_bytes(), signature), "not the flat one");
        node.unsealed.set(1);
        assert!(aggregate_pass_tree(&node, &kp, 7, &t, |_, _, _| panic!("nothing to prove")).await.unwrap().is_none(), "under 2L unsealed");
        // Review m7: a daemon whose build rebuilds other pins than the chain's refuses before it
        // proves anything (hours of proving for a root admission would refuse).
        let mut other = t.clone();
        other.steps[1].key = [9; 4];
        node.tree = Some(serde_json::to_value(randprotocol_node::rpc::TreeStatus::of(&other)).unwrap());
        let e = daemon_tree_of(&node, &stub).await.unwrap_err();
        assert!(format!("{e:#}").contains("does not reproduce") && format!("{e:#}").contains("tree level 3"), "{e:#}");
        node.tree = None;
        let e = daemon_tree_of(&node, &stub).await.unwrap_err();
        assert!(format!("{e:#}").contains("aggregation_tree"), "{e:#}");
    }

    /// `rand-node aggregate --layout tree|flat`, flat by default.
    #[test]
    fn the_aggregate_command_takes_a_layout() {
        let layout = |args: &[&str]| match Cli::try_parse_from(["rand-node", "aggregate", "--key", "k"].iter().copied().chain(args.iter().copied())) {
            Ok(Cli { cmd: Cmd::Aggregate { layout, .. }, .. }) => Ok(layout),
            Ok(_) => panic!("not the aggregate command"),
            Err(e) => Err(e.to_string()),
        };
        assert_eq!(layout(&[]), Ok(randprotocol_core::types::AggregateLayout::Flat));
        assert_eq!(layout(&["--layout", "tree"]), Ok(randprotocol_core::types::AggregateLayout::Tree));
        assert_eq!(layout(&["--layout", "flat"]), Ok(randprotocol_core::types::AggregateLayout::Flat));
        assert!(layout(&["--layout", "bush"]).is_err());
    }

    fn moving_node(me: randprotocol_core::Address, payout: ShieldedAddress) -> MovingNode {
        let env = || Envelope { kem_ct: vec![1; 8], to_receiver: vec![2; 4], to_sender: vec![3; 4], body: vec![4; 16] };
        let bundle = randprotocol_core::Bundle {
            anchor: [0; 8],
            nullifiers: [[1; 8], [2; 8], [3; 8], [4; 8]],
            commitments: [[5; 8], [6; 8], [7; 8], [8; 8]],
            fee: randprotocol_core::gas::BUNDLE_BASE + 25,
            burn_a: 0,
            burn_r: 0,
            burn_asset: 0,
            time: 1,
            envelopes: [env(), env(), env(), env()],
            proof: b"the bundle proof".to_vec(),
            auth_commit: [0; 8],
            auth_proof: Vec::new(),
        };
        MovingNode {
            height: std::cell::Cell::new(100),
            sealed_blocks: std::cell::Cell::new(0),
            nonce: std::cell::Cell::new(0),
            excess: std::cell::Cell::new(25),
            limits: Some(serde_json::json!({ "fee_rules": null })),
            me,
            payout,
            raw: randprotocol_core::Transaction::shielded(7, bundle, randprotocol_core::Action::None),
            status_calls: std::cell::Cell::new(0),
            fail_status: |_| false,
            sent: std::cell::RefCell::new(Vec::new()),
            chain_moves_after: None,
            unregistered_reads: std::cell::Cell::new(0),
            binding_refused: false,
            rand_price: serde_json::Value::Null,
            refuse_payout: std::cell::Cell::new(0),
            refused: std::cell::RefCell::new(Vec::new()),
            evict: std::cell::Cell::new(0),
            uncommitted_polls: std::cell::Cell::new(0),
            status_polls: std::cell::Cell::new(0),
            unsealed: std::cell::Cell::new(1),
            tree: None,
        }
    }

    /// The watch loop under test: zero interval, so no test sleeps.
    fn watch_config(max_failures: u32) -> DaemonConfig {
        DaemonConfig { watch: true, interval: Duration::ZERO, no_wait: false, max_failures, tree: None }
    }

    fn fake_prove(_: FriProfile, _: &[Vec<u8>], _: &[u32; 8]) -> Result<Vec<u8>> {
        Ok(b"the aggregate proof".to_vec())
    }

    /// A failed pass in `--watch` is logged and retried, not the end of the daemon: the first
    /// `rand_status` fails as a dropped connection would, the next pass seals. (The run ends when
    /// the stub's node moves to another chain — a stop-class error, below.)
    #[tokio::test]
    async fn the_watch_loop_retries_a_failed_pass_and_seals_on_the_next() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout);
        node.fail_status = |i| i == 0;
        node.chain_moves_after = Some(1);
        let err = aggregate_loop(&node, &kp, 7, &watch_config(5), fake_prove).await.unwrap_err();
        assert_eq!(node.sent.borrow().len(), 1, "the second pass sealed one aggregate");
        assert!(matches!(stop_reason(&err), Some(StopError::ChainIdMismatch { expected: 7, got: 8 })), "{err:#}");
    }

    /// The cap counts *consecutive* failures: a sealed pass resets it. Fail, seal, fail, seal
    /// under a cap of 2 never reaches it.
    #[tokio::test]
    async fn the_watch_loops_failure_count_resets_on_a_sealed_pass() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout);
        // Calls 0 and 3 are the first of passes 1 and 3; a sealed pass makes two (before and after
        // the prove).
        node.fail_status = |i| i == 0 || i == 3;
        node.chain_moves_after = Some(2);
        let err = aggregate_loop(&node, &kp, 7, &watch_config(2), fake_prove).await.unwrap_err();
        assert_eq!(node.sent.borrow().len(), 2, "both retries sealed: {err:#}");
        assert!(matches!(stop_reason(&err), Some(StopError::ChainIdMismatch { .. })), "{err:#}");
    }

    /// A permanently broken setup does not spin forever: after `--watch-max-failures` consecutive
    /// failed passes the loop exits with an error naming the cap and carrying the last failure.
    #[tokio::test]
    async fn the_watch_loop_gives_up_after_the_failure_cap() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout);
        node.fail_status = |_| true;
        let err = aggregate_loop(&node, &kp, 7, &watch_config(3), fake_prove).await.unwrap_err();
        let msg = format!("{err:#}");
        assert_eq!(node.status_calls.get(), 3, "three passes, then stop");
        assert!(msg.contains("3 consecutive"), "{msg}");
        assert!(msg.contains("connection reset by peer (call 2)"), "the last error is carried: {msg}");
        assert!(stop_reason(&err).is_none(), "a retryable error, capped — not a stop-class one");
        assert!(node.sent.borrow().is_empty());
    }

    /// Stop-class errors end the watch loop without a retry. The node's genesis reports no
    /// `binding_domain` for the chain: it cannot change while the daemon runs, so the first pass
    /// stops. The node moving to another chain is caught by the per-pass `rand_chainId` check from
    /// the second pass on (the first trusts the read at start): here it moves after the first
    /// seal, and the next pass stops — under a cap of 1, which a retryable failure would also
    /// hit, so the error's class is what is checked.
    #[tokio::test]
    async fn the_watch_loop_stops_at_once_on_a_stop_class_error() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());

        let mut node = moving_node(kp.address(), payout.clone());
        node.binding_refused = true;
        let err = aggregate_loop(&node, &kp, 7, &watch_config(5), fake_prove).await.unwrap_err();
        assert!(matches!(stop_reason(&err), Some(StopError::NoBindingDomain { chain_id: 7 })), "{err:#}");
        let msg = format!("{err:#}");
        assert!(msg.contains("[14, 15, 16, 17, 18, 19]") && msg.contains("rand-node genesis --binding-domain 1"), "the client's advice: {msg}");
        assert_eq!(node.status_calls.get(), 1, "one pass, not five");

        let mut node = moving_node(kp.address(), payout);
        node.chain_moves_after = Some(1);
        let err = aggregate_loop(&node, &kp, 7, &watch_config(1), fake_prove).await.unwrap_err();
        assert!(matches!(stop_reason(&err), Some(StopError::ChainIdMismatch { expected: 7, got: 8 })), "{err:#}");
        assert_eq!(node.sent.borrow().len(), 1);
        assert_eq!(node.status_calls.get(), 2, "the pass after the move starts nothing");
    }

    /// A key not yet in the register is a retryable failure, not a stop: a daemon started right
    /// after `aggregator register` was submitted recovers once the registration commits, with no
    /// operator action. Two passes find no row, the third seals.
    #[tokio::test]
    async fn the_watch_loop_waits_out_a_pending_registration() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout);
        node.unregistered_reads.set(2);
        node.chain_moves_after = Some(1);
        let err = aggregate_loop(&node, &kp, 7, &watch_config(3), fake_prove).await.unwrap_err();
        assert_eq!(node.sent.borrow().len(), 1, "sealed once registered: {err:#}");
        assert!(matches!(stop_reason(&err), Some(StopError::ChainIdMismatch { .. })), "{err:#}");
    }

    /// A key that never registers is bounded by the cap like any other failure, and the error
    /// keeps the register's own wording.
    #[tokio::test]
    async fn the_watch_loop_gives_up_on_a_key_that_never_registers() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let node = moving_node(Keypair::from_seed([10; 32]).unwrap().address(), payout);
        let err = aggregate_loop(&node, &kp, 7, &watch_config(4), fake_prove).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(stop_reason(&err).is_none(), "{msg}");
        assert!(err.chain().any(|e| e.is::<NotRegistered>()), "{msg}");
        assert!(msg.contains("4 consecutive") && msg.contains("is not in the aggregator register"), "{msg}");
        assert_eq!(node.status_calls.get(), 4);
        assert!(node.sent.borrow().is_empty());
    }

    /// Without `--watch` nothing changes: a failed pass is the command's error, at once.
    #[tokio::test]
    async fn a_one_shot_run_fails_on_a_failed_pass() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let mut node = moving_node(kp.address(), payout);
        node.fail_status = |i| i == 0;
        let cfg = DaemonConfig { watch: false, ..watch_config(5) };
        let err = aggregate_loop(&node, &kp, 7, &cfg, fake_prove).await.unwrap_err();
        assert!(format!("{err:#}").contains("connection reset by peer"), "{err:#}");
        assert_eq!(node.status_calls.get(), 1, "no retry");
        // And a pass that seals returns Ok once.
        let node = moving_node(kp.address(), randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key()));
        aggregate_loop(&node, &kp, 7, &cfg, fake_prove).await.unwrap();
        assert_eq!(node.sent.borrow().len(), 1);
        // The one round trusts the chain id read at start: no second `rand_chainId` (a node that
        // would now answer 8 is never asked).
        let mut node = moving_node(kp.address(), randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key()));
        node.chain_moves_after = Some(0);
        aggregate_loop(&node, &kp, 7, &cfg, fake_prove).await.unwrap();
        assert_eq!(node.sent.borrow().len(), 1);
    }

    /// The interface review's IFACE-8: the prove takes ~26 minutes and the payout note's `time`
    /// must sit inside the ledger's 256-block window of the head at submission, so the pass
    /// reads the head — and the schedule index the subsidy is paid at — after the prove,
    /// immediately before building the transaction. Read before it (as the daemon did), the
    /// aggregate was built at `time = 101` against a head that had moved to 2000: out of window,
    /// refused. The nonce stays read before (the proof binds it, AGG-2).
    #[tokio::test]
    async fn the_aggregate_pass_reads_time_and_schedule_after_proving() {
        use randprotocol_core::confidential::ConfidentialExecutor;
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let node = moving_node(kp.address(), payout.clone());
        let tx = aggregate_pass(&node, &kp, 7, |profile, raw, binding| {
            assert_eq!(profile, FriProfile::Test);
            assert_eq!(raw, &[b"the bundle proof".to_vec()][..], "the tape is the stored bundle proof");
            assert_eq!(
                binding,
                &randprotocol_core::types::actions::aggregate_binding(7, &kp.address(), 0),
                "the proof binds the nonce read before proving"
            );
            // The chain moves on while the prover works: 1900 blocks, one sealed block.
            node.height.set(2000);
            node.sealed_blocks.set(1);
            Ok(b"the aggregate proof".to_vec())
        })
        .await
        .unwrap()
        .expect("one bundle to cover");
        let randprotocol_core::Action::Aggregate { covers, nonce, time, r, envelope, proof, .. } = &tx.action else {
            panic!("not an aggregate: {tx:?}")
        };
        assert_eq!(*time, 2001, "time is read from the head at submission, not before the prove");
        assert_eq!(*nonce, 0);
        assert_eq!(covers, &vec![node.raw.hash()]);
        assert_eq!(proof, &b"the aggregate proof".to_vec());
        // The subsidy at the schedule index after the prove (halving every sealed block: 1000 >> 1),
        // plus the node's bucketed excess — and the envelope opens to exactly that note.
        let amount = 500 + 25;
        let cm = ZkExecutor::new(FriProfile::Test).note_commitment(&payout.pk, &[0; 8], amount, 0, *time, r);
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
            .open_as_receiver(cm, &payee.viewing_key())
            .expect("the payout note opens at the post-prove amount and time");
        assert_eq!(opened.amount, amount);
    }

    /// Fee feedback, `fees.subsidy_net_of_fees` (`docs/fees.md` §1.3): the ledger pays
    /// `max(schedule, shares)` and derives the payout note from that, never from the envelope —
    /// so a pass that sealed `schedule + shares` (as it did) had its aggregate admitted and
    /// applied, and its envelope opened to a note matching no leaf: the payout was lost to the
    /// wallet. The pass reads the rule off `rand_getLimits.fee_rules` and seals the ledger's own
    /// payout: checked here against `Ledger::derived_commitment` — the commitment admission and
    /// apply derive — on a ledger in the same state, for shares below, at and above the
    /// 1000-unit schedule.
    #[tokio::test]
    async fn the_aggregate_pass_seals_the_ledgers_payout_under_subsidy_net_of_fees() {
        use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregatorEntry};
        use randprotocol_core::ledger::{FeesConfig, Ledger};
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        for (shares, paid) in [(25u64, 1000u64), (999, 1000), (1000, 1000), (1500, 1500)] {
            let mut node = moving_node(kp.address(), payout.clone());
            node.excess.set(shares);
            node.limits = Some(serde_json::json!({ "fee_rules": { "burn_base": false, "subsidy_net_of_fees": true } }));
            let tx = aggregate_pass(&node, &kp, 7, |_, _, _| Ok(b"the aggregate proof".to_vec()))
                .await
                .unwrap()
                .expect("one bundle to cover");

            // The ledger in the node's state: the schedule at n = 0, the register row, the bucket.
            let mut l = Ledger::new(7, [0; 8], Default::default(), &ex);
            l.set_aggregation(Some(AggregationConfig {
                bond: 100,
                max_covers: 3,
                subsidy_base: 1000,
                halving_blocks: 1,
                window: 256,
                admitted_shapes: vec![],
            }));
            l.set_fees(FeesConfig { burn_base: None, subsidy_net_of_fees: Some(true), burn_floor: None, proposer_share_bps: None, prove_base: None, usd_subsidy: None });
            l.set_aggregators(
                [(
                    kp.address(),
                    AggregatorEntry { public_key: kp.public_key().clone(), bond: 100, payout: payout.clone(), nonce: 0, unbonding: None },
                )]
                .into(),
            );
            l.set_unsealed_fees([(node.raw.hash(), (shares, kp.address(), u64::MAX))].into());
            let cm = l.derived_commitment(&tx.action, &ex).expect("the ledger derives the payout note");

            let randprotocol_core::Action::Aggregate { envelope, .. } = &tx.action else { panic!("not an aggregate: {tx:?}") };
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .unwrap_or_else(|| panic!("shares {shares}: the envelope opens to the ledger's note"));
            assert_eq!(opened.amount, paid, "shares {shares}: max(schedule, shares)");
        }
    }

    /// The dollar-indexed subsidy in the daemon: under `fees.usd_subsidy` the pass reads the
    /// voted price off `rand_getRandPrice` and, while the node says it is `fresh`, seals the
    /// dollar target converted at it (capped) plus the shares; a stale price seals the RAND
    /// schedule. Each sealed envelope must open to `Ledger::derived_commitment` on a ledger in the
    /// same state — the price fresh, or stale, at the height the aggregate lands (`height + 1`).
    /// With `subsidy_net_of_fees` beside it the dollar schedule is netted like the RAND one.
    #[tokio::test]
    async fn the_aggregate_pass_seals_the_ledgers_payout_under_a_voted_price() {
        use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregatorEntry};
        use randprotocol_core::ledger::fees::UsdSubsidy;
        use randprotocol_core::ledger::rand_price::RandPrice;
        use randprotocol_core::ledger::{FeesConfig, Ledger};
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        // $0.000005 a block, capped at 600 units: at 0.01 $/RAND (10 000 µ$) the target is
        // ⌊5 · 10⁹ / 10 000⌋ = 500 000 units, so the cap binds; at 10 $/RAND it is 500.
        let usd = UsdSubsidy { usd_micros_per_sealed_block: 5, max_subsidy_per_block: 600, price_max_age_blocks: 10, initial_price_micros: 150_000 };
        // (price, set at, net, shares, paid). The node's head is 100, so the aggregate lands at
        // 101: a price set at 91 is fresh there, one set at 90 is stale (age 11).
        for (price, set_at, net, shares, paid) in [
            (10_000_000u64, 91u64, false, 25u64, 500 + 25),
            (10_000, 91, false, 25, 600 + 25),
            // Stale: the RAND schedule (1000) clamped to the 600 cap (ruling 2026-10-09).
            (10_000_000, 90, false, 25, 600 + 25),
            (10_000_000, 91, true, 25, 500),
            (10_000_000, 91, true, 700, 700),
        ] {
            let what = format!("price {price} set at {set_at}, net {net}, shares {shares}");
            let mut node = moving_node(kp.address(), payout.clone());
            node.excess.set(shares);
            node.limits = Some(serde_json::json!({ "fee_rules": {
                "burn_base": false, "subsidy_net_of_fees": net,
                "usd_subsidy": { "usd_micros_per_sealed_block": "5", "max_subsidy_per_block": "600", "price_max_age_blocks": 10 },
            } }));
            node.rand_price = serde_json::json!({
                "price_micros_per_rand": price.to_string(), "set_at_height": set_at, "nonce": 1,
                "fresh": 101 - set_at <= 10, "max_age_blocks": 10,
            });
            let tx = aggregate_pass(&node, &kp, 7, |_, _, _| Ok(b"the aggregate proof".to_vec()))
                .await
                .unwrap()
                .expect("one bundle to cover");

            let mut l = Ledger::new(7, [0; 8], Default::default(), &ex);
            l.set_height(101);
            l.set_aggregation(Some(AggregationConfig { bond: 100, max_covers: 3, subsidy_base: 1000, halving_blocks: 1, window: 256, admitted_shapes: vec![] }));
            l.set_fees(FeesConfig { subsidy_net_of_fees: net.then_some(true), usd_subsidy: Some(usd.clone()), ..Default::default() });
            l.set_rand_price(Some(RandPrice { price_micros_per_rand: price, set_at_height: set_at, nonce: 1 }));
            l.set_aggregators(
                [(
                    kp.address(),
                    AggregatorEntry { public_key: kp.public_key().clone(), bond: 100, payout: payout.clone(), nonce: 0, unbonding: None },
                )]
                .into(),
            );
            l.set_unsealed_fees([(node.raw.hash(), (shares, kp.address(), u64::MAX))].into());
            let cm = l.derived_commitment(&tx.action, &ex).expect("the ledger derives the payout note");
            let randprotocol_core::Action::Aggregate { envelope, .. } = &tx.action else { panic!("not an aggregate: {tx:?}") };
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .unwrap_or_else(|| panic!("{what}: the envelope opens to the ledger's note"));
            assert_eq!(opened.amount, paid, "{what}");
        }
    }

    /// Review 2026-10-09, Important 1, in the daemon: a submission refused for its payout
    /// (`PayoutMismatch` — here the stand-in moves the schedule index on by one, a halving at
    /// `halving_blocks: 1`, as a competing aggregate would) and an aggregate the pool evicted are
    /// each **re-sealed**, not re-proved: one prove, then a second seal at the moved schedule whose
    /// `payout_total` is what the ledger now pays, signed, and the same proof bytes.
    #[tokio::test]
    async fn the_daemon_reseals_after_a_payout_refusal_and_after_an_eviction() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let cfg = DaemonConfig { watch: false, interval: Duration::ZERO, no_wait: false, max_failures: 1, tree: None };
        let proves = std::cell::Cell::new(0u32);
        let prove = |_: FriProfile, _: &[Vec<u8>], _: &[u32; 8]| {
            proves.set(proves.get() + 1);
            Ok(b"the aggregate proof".to_vec())
        };

        // Refused once for its payout: re-sealed at the halved schedule.
        let node = moving_node(kp.address(), payout.clone());
        node.refuse_payout.set(1);
        assert!(aggregate_round(&node, &kp, 7, &cfg, false, prove).await.unwrap(), "an aggregate was sealed");
        assert_eq!(proves.get(), 1, "one prove");
        let total = |tx: &randprotocol_core::Transaction| match &tx.action {
            randprotocol_core::Action::Aggregate { payout_total, proof, .. } => (*payout_total, proof.clone()),
            _ => panic!("not an aggregate"),
        };
        let (refused, refused_proof) = total(&node.refused.borrow()[0]);
        let (sent, sent_proof) = total(&node.sent.borrow()[0]);
        assert_eq!((refused, sent), (1000 + 25, 500 + 25), "sealed at n = 0, re-sealed at n = 1");
        assert_eq!(refused_proof, sent_proof, "the proof is reused");
        assert_eq!(node.sent.borrow().len(), 1);

        // Evicted once from the pool: re-sealed and submitted again, still one prove.
        proves.set(0);
        let node = moving_node(kp.address(), payout.clone());
        node.evict.set(1);
        let prove = |_: FriProfile, _: &[Vec<u8>], _: &[u32; 8]| {
            proves.set(proves.get() + 1);
            Ok(b"the aggregate proof".to_vec())
        };
        assert!(aggregate_round(&node, &kp, 7, &cfg, false, prove).await.unwrap());
        assert_eq!(proves.get(), 1, "one prove");
        assert_eq!(node.sent.borrow().len(), 2, "the evicted aggregate, then its re-seal");

        // Past MAX_RESEALS refusals the pass fails (a watch loop proves afresh next pass).
        let node = moving_node(kp.address(), payout);
        node.refuse_payout.set(MAX_RESEALS + 1);
        let e = aggregate_round(&node, &kp, 7, &cfg, false, |_, _, _| Ok(b"p".to_vec())).await.unwrap_err();
        assert!(format!("{e:#}").contains("payout_total is"), "{e:#}");
        assert_eq!(node.refused.borrow().len() as u32, MAX_RESEALS + 1);
    }

    /// Re-review 2026-10-09: an aggregate inside a certified-but-uncommitted block is out of the
    /// pool and `unknown` for a few polls before it commits. The daemon keeps polling and reports
    /// success without re-sealing — including when the commit shows first as the spent register
    /// nonce. A genuine eviction (unknown past `UNKNOWN_POLLS`, the nonce unspent) still re-seals.
    #[tokio::test]
    async fn the_daemon_waits_out_the_certified_window_and_reseals_only_a_real_eviction() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let cfg = DaemonConfig { watch: false, interval: Duration::ZERO, no_wait: false, max_failures: 1, tree: None };

        // Unknown for 5 polls, then committed: one submission, success. The fifth `unknown` is
        // answered as the commit lands (the nonce moves), so the pass sees the spent nonce first.
        let node = moving_node(kp.address(), payout.clone());
        node.uncommitted_polls.set(5);
        assert!(aggregate_round(&node, &kp, 7, &cfg, false, |_, _, _| Ok(b"p".to_vec())).await.unwrap());
        assert_eq!(node.sent.borrow().len(), 1, "no re-seal in the certified window");
        assert_eq!(node.nonce.get(), 1, "it committed");

        // Unknown for longer than a handful of polls but well under the bound: still one submission.
        let node = moving_node(kp.address(), payout.clone());
        node.uncommitted_polls.set(UNKNOWN_POLLS - 1);
        assert!(aggregate_round(&node, &kp, 7, &cfg, false, |_, _, _| Ok(b"p".to_vec())).await.unwrap());
        assert_eq!(node.sent.borrow().len(), 1);

        // A real eviction: unknown for good, the nonce unspent — re-sealed after the bound.
        let node = moving_node(kp.address(), payout);
        node.evict.set(1);
        assert!(aggregate_round(&node, &kp, 7, &cfg, false, |_, _, _| Ok(b"p".to_vec())).await.unwrap());
        assert_eq!(node.sent.borrow().len(), 2, "the evicted aggregate, then its re-seal");
        assert!(node.status_polls.get() >= UNKNOWN_POLLS, "only after the bound");
    }

    /// Issue #132: the pass reads the fee rules through the node's cached limits
    /// (`AggregateNode::fee_rules`, `RpcClient::fee_rules`), never through a `rand_getLimits` call
    /// of its own on every pass — so a node with no `rand_getLimits` at all, and one whose reply
    /// predates `fee_rules`, both still get an aggregate, sealed at the default rules: the
    /// schedule plus the shares (1000 + 25), checked against the commitment the ledger derives on a
    /// ledger with no `fees` section.
    #[tokio::test]
    async fn the_aggregate_pass_seals_at_the_default_rules_on_a_node_without_fee_rules() {
        use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregatorEntry};
        use randprotocol_core::ledger::Ledger;
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        for (what, limits) in [("a node with no rand_getLimits", None), ("a reply without fee_rules", Some(serde_json::json!({})))] {
            let mut node = moving_node(kp.address(), payout.clone());
            node.limits = limits;
            let tx = aggregate_pass(&node, &kp, 7, |_, _, _| Ok(b"the aggregate proof".to_vec()))
                .await
                .unwrap_or_else(|e| panic!("{what}: the pass must not fail on the fee rules: {e:#}"))
                .expect("one bundle to cover");

            let mut l = Ledger::new(7, [0; 8], Default::default(), &ex);
            l.set_aggregation(Some(AggregationConfig {
                bond: 100,
                max_covers: 3,
                subsidy_base: 1000,
                halving_blocks: 1,
                window: 256,
                admitted_shapes: vec![],
            }));
            l.set_aggregators(
                [(
                    kp.address(),
                    AggregatorEntry { public_key: kp.public_key().clone(), bond: 100, payout: payout.clone(), nonce: 0, unbonding: None },
                )]
                .into(),
            );
            l.set_unsealed_fees([(node.raw.hash(), (25, kp.address(), u64::MAX))].into());
            let cm = l.derived_commitment(&tx.action, &ex).expect("the ledger derives the payout note");

            let randprotocol_core::Action::Aggregate { envelope, .. } = &tx.action else { panic!("not an aggregate: {tx:?}") };
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .unwrap_or_else(|| panic!("{what}: the envelope opens to the ledger's note"));
            assert_eq!(opened.amount, 1000 + 25, "{what}: the default rules pay schedule + shares");
        }
    }

    /// Issue #135 in the daemon: under `fees.burn_floor` the ledger buckets a covered bundle's
    /// `fee − floor` — for a Deploy, the fee less its base *and* per-word term — and pays the
    /// aggregate `max(schedule, shares)` from those bucket entries. The node serves them as
    /// `rand_getUnsealed`'s `excess`; the pass must net exactly that and never re-derive a share
    /// from the raw transaction it fetches (`fee − BUNDLE_BASE` would add the per-word term back).
    /// Here the node serves all three flags and a covered Deploy whose served share is its
    /// `fee − floor`; the sealed envelope must open to `Ledger::derived_commitment` on a ledger in
    /// the same state under the same rules, for shares below and above the 1000-unit schedule. The Deploy's
    /// per-word term (900 000 units for nine words) dwarfs the schedule, so a share re-derived as
    /// `fee − BUNDLE_BASE` would seal a different amount in both cases and the payout would be lost.
    #[tokio::test]
    async fn the_aggregate_pass_seals_the_ledgers_payout_under_burn_floor_from_the_nodes_shares() {
        use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregatorEntry};
        use randprotocol_core::ledger::{FeesConfig, Ledger};
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        let rules = FeesConfig { burn_base: Some(true), subsidy_net_of_fees: Some(true), burn_floor: Some(true), proposer_share_bps: None, prove_base: None, usd_subsidy: None };
        let deploy = randprotocol_core::Action::Deploy { base_pc: 0, words: vec![0x13; 9], public: vec![] };
        let floor = randprotocol_core::gas::fee_floor(&deploy);
        assert!(floor > randprotocol_core::gas::BUNDLE_BASE, "a Deploy's floor is over the base");
        for (shares, paid) in [(25u64, 1000u64), (1500, 1500)] {
            let mut node = moving_node(kp.address(), payout.clone());
            // The covered bundle: a Deploy paying its floor plus the share the node's bucket holds.
            node.raw.bundle.as_mut().unwrap().fee = floor + shares;
            node.raw.action = deploy.clone();
            node.excess.set(shares);
            node.limits = Some(serde_json::json!({ "fee_rules": { "burn_base": true, "subsidy_net_of_fees": true, "burn_floor": true } }));
            assert_eq!(node.fee_rules().await.unwrap(), rules, "the node's rules reach the pass whole");
            let tx = aggregate_pass(&node, &kp, 7, |_, _, _| Ok(b"the aggregate proof".to_vec()))
                .await
                .unwrap()
                .expect("one bundle to cover");

            let mut l = Ledger::new(7, [0; 8], Default::default(), &ex);
            l.set_aggregation(Some(AggregationConfig {
                bond: 100,
                max_covers: 3,
                subsidy_base: 1000,
                halving_blocks: 1,
                window: 256,
                admitted_shapes: vec![],
            }));
            l.set_fees(rules.clone());
            l.set_aggregators(
                [(
                    kp.address(),
                    AggregatorEntry { public_key: kp.public_key().clone(), bond: 100, payout: payout.clone(), nonce: 0, unbonding: None },
                )]
                .into(),
            );
            l.set_unsealed_fees([(node.raw.hash(), (shares, kp.address(), u64::MAX))].into());
            let cm = l.derived_commitment(&tx.action, &ex).expect("the ledger derives the payout note");

            let randprotocol_core::Action::Aggregate { envelope, .. } = &tx.action else { panic!("not an aggregate: {tx:?}") };
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .unwrap_or_else(|| panic!("shares {shares}: the envelope opens to the ledger's note"));
            assert_eq!(opened.amount, paid, "shares {shares}: max(schedule, the node's fee − floor shares)");
            assert_ne!(
                opened.amount,
                1000u64.max(node.raw.fee() - randprotocol_core::gas::BUNDLE_BASE),
                "shares {shares}: not the amount a share re-derived as fee − BUNDLE_BASE would seal"
            );
        }
    }

    /// The fee split in the daemon (`docs/compute-optimization.md` §6.2–§6.3): under
    /// `fees { proposer_share_bps: 4000, prove_base: 600000 }` the ledger buckets a covered
    /// transfer's tip, its `prove_base` whole and the aggregator's 60 % of the base in one entry,
    /// which the node serves as `rand_getUnsealed`'s `excess`. The pass seals from that entry —
    /// nothing in what it seals changes — so its envelope opens to `Ledger::derived_commitment`
    /// under the same rules, with and without `subsidy_net_of_fees`; a share re-derived from the
    /// raw transaction (`fee − BUNDLE_BASE`) would miss the base part and be lost.
    #[tokio::test]
    async fn the_aggregate_pass_seals_shares_that_include_prove_base_and_the_base_part() {
        use randprotocol_core::ledger::aggregation::{AggregationConfig, AggregatorEntry};
        use randprotocol_core::ledger::{FeesConfig, Ledger};
        use randprotocol_core::gas::BUNDLE_BASE;
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        let (prove_base, tip) = (600_000u64, 25u64);
        let shares = tip + prove_base + BUNDLE_BASE * 6_000 / 10_000;
        for net in [false, true] {
            let rules = FeesConfig {
                burn_base: None,
                subsidy_net_of_fees: net.then_some(true),
                burn_floor: None,
                proposer_share_bps: Some(4000),
                prove_base: Some(prove_base),
                usd_subsidy: None,
            };
            let mut node = moving_node(kp.address(), payout.clone());
            node.raw.bundle.as_mut().unwrap().fee = BUNDLE_BASE + prove_base + tip;
            node.excess.set(shares);
            node.limits = Some(serde_json::json!({ "fee_rules": {
                "burn_base": false, "subsidy_net_of_fees": net, "burn_floor": false,
                "proposer_share_bps": 4000, "prove_base": prove_base.to_string(),
            } }));
            let mut want_rules = rules.clone();
            want_rules.burn_base = Some(false);
            want_rules.burn_floor = Some(false);
            want_rules.subsidy_net_of_fees = Some(net);
            assert_eq!(node.fee_rules().await.unwrap(), want_rules, "net {net}: the node's rules reach the pass whole");
            let tx = aggregate_pass(&node, &kp, 7, |_, _, _| Ok(b"the aggregate proof".to_vec()))
                .await
                .unwrap()
                .expect("one bundle to cover");

            let mut l = Ledger::new(7, [0; 8], Default::default(), &ex);
            l.set_aggregation(Some(AggregationConfig {
                bond: 100,
                max_covers: 3,
                subsidy_base: 1000,
                halving_blocks: 1,
                window: 256,
                admitted_shapes: vec![],
            }));
            l.set_fees(rules);
            l.set_aggregators(
                [(
                    kp.address(),
                    AggregatorEntry { public_key: kp.public_key().clone(), bond: 100, payout: payout.clone(), nonce: 0, unbonding: None },
                )]
                .into(),
            );
            l.set_unsealed_fees([(node.raw.hash(), (shares, kp.address(), u64::MAX))].into());
            let cm = l.derived_commitment(&tx.action, &ex).expect("the ledger derives the payout note");

            let randprotocol_core::Action::Aggregate { envelope, .. } = &tx.action else { panic!("not an aggregate: {tx:?}") };
            let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
                .open_as_receiver(cm, &payee.viewing_key())
                .unwrap_or_else(|| panic!("net {net}: the envelope opens to the ledger's note"));
            let paid = if net { shares.max(1000) } else { 1000 + shares };
            assert_eq!(opened.amount, paid, "net {net}: the shares carry prove_base and 60 % of the base");
            assert_ne!(shares, node.raw.fee() - BUNDLE_BASE, "net {net}: not a share re-derived as fee − BUNDLE_BASE");
        }
    }

    /// And a pass whose nonce moved while proving is abandoned: the proof is bound to the old
    /// nonce (AGG-2) and can never verify, so it is not submitted to certain refusal.
    #[tokio::test]
    async fn the_aggregate_pass_abandons_a_proof_whose_nonce_moved() {
        let kp = Keypair::from_seed([9; 32]).unwrap();
        let payout = randprotocol_zkvm::address::address_of(&SpendKey([7; 8]).viewing_key());
        let node = moving_node(kp.address(), payout);
        let err = aggregate_pass(&node, &kp, 7, |_, _, _| {
            node.nonce.set(1);
            Ok(b"the aggregate proof".to_vec())
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("nonce moved from 0 to 1"), "{err}");
    }

    #[test]
    fn the_cli_withdraw_note_is_the_note_the_ledger_derives() {
        use randprotocol_core::confidential::ConfidentialExecutor;
        let payee = SpendKey([7; 8]);
        let payout = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let base = randprotocol_core::gas::BUNDLE_BASE;
        let amount = 5 * UNITS_PER_RAND;
        let time = 1994;
        let (note, envelope) = sealed_withdraw_note(&payout, amount - base, time, EnvelopeFormat::Legacy).unwrap();

        // Exactly what `ledger::staking::withdraw_note` hashes: the payout key, no sender, the
        // amount less the base, asset 0, the action's `time`, and the blinding the action carries.
        let ex = ZkExecutor::new(FriProfile::Test);
        let cm = ex.note_commitment(&payout.pk, &[0; 8], amount - base, 0, time, &note.r);
        assert_eq!(note.commitment(), cm, "the CLI's note is not the note the chain will derive");
        // The base really is taken off here: a note for the gross amount is a different note.
        assert_ne!(ex.note_commitment(&payout.pk, &[0; 8], amount, 0, time, &note.r), cm);
        // And a note at another time is another note, which is why the action carries `time`.
        assert_ne!(ex.note_commitment(&payout.pk, &[0; 8], amount - base, 0, time + 1, &note.r), cm);

        // The envelope opens to that note for the payout wallet, so the payee finds it by
        // scanning rather than by being told it exists.
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&envelope)
            .open_as_receiver(cm, &payee.viewing_key())
            .expect("the payout wallet opens its own note");
        assert_eq!(opened, note);
        assert_eq!(opened.amount, amount - base);
    }

    /// Genesis vesting: the note `rand-node vesting claim` seals is the note the ledger derives
    /// for the action it signs (`ledger::vesting`, through `Ledger::derived_commitment`), with
    /// the real executor — and the holder's wallet opens it.
    #[test]
    fn the_cli_vesting_note_is_the_note_the_ledger_derives() {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig, VestingRegister};
        let holder = SpendKey([9; 8]);
        let to = randprotocol_zkvm::address::address_of(&holder.viewing_key());
        let base = randprotocol_core::gas::BUNDLE_BASE;
        let (amount, time) = (3 * UNITS_PER_RAND, 77);
        let (note, envelope) = sealed_vesting_note(&to, amount - base, time, EnvelopeFormat::Legacy).unwrap();
        let ex = ZkExecutor::new(FriProfile::Test);
        let action = randprotocol_core::Action::ClaimVested {
            entry: [1; 32],
            amount,
            nonce: 0,
            to: to.clone(),
            time,
            r: note.r,
            envelope: envelope.clone(),
            signature: randprotocol_core::crypto::Signature::empty(),
        };
        let mut ledger = pinned_genesis().build(&ex).unwrap().ledger;
        let key = Keypair::from_seed([4; 32]).unwrap();
        ledger.set_vesting(Some(VestingRegister::from_config(&VestingConfig {
            entries: vec![VestingEntryConfig {
                id: [1; 32],
                class: Class::Partner,
                beneficiary: key.public_key().clone(),
                revokers: Vec::new(),
                threshold: None,
                treasury: None,
                amount: 10 * UNITS_PER_RAND,
                start_ms: 0,
                cliff_ms: 0,
                linear_ms: 1,
                step_ms: None,
            }],
        })));
        assert_eq!(ledger.derived_commitment(&action, &ex), Some(note.commitment()), "the CLI's note is the chain's");
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&envelope)
            .open_as_receiver(note.commitment(), &holder.viewing_key())
            .expect("the holder's wallet opens its claim");
        assert_eq!(opened.amount, amount - base);
    }

    /// The `--vesting` file format is `docs/vesting.md`'s example, verbatim: a doc that drifts
    /// from what `rand-node genesis --vesting` reads fails here.
    #[test]
    fn the_documented_vesting_file_parses_and_validates() {
        let doc = include_str!("../../../docs/vesting.md");
        let start = doc.find("```json\n{\n  \"entries\"").expect("docs/vesting.md carries the example file");
        let body = &doc[start + "```json\n".len()..];
        let mut json = body[..body.find("```").unwrap()].to_string();
        // The keys and the treasury are `"<…>"` placeholders in the doc: stand a real one in
        // for each (a distinct key per revoker: the section refuses one listed twice).
        let key = Keypair::from_seed([6; 32]).unwrap().public_key().to_hex();
        let treasury = pinned_payee().to_string();
        let mut revokers = 0u8;
        while let Some(a) = json.find("\"<") {
            let b = a + json[a..].find(">\"").unwrap() + 2;
            let k = if json[a..b].contains("revoker") {
                revokers += 1;
                Keypair::from_seed([6 + revokers; 32]).unwrap().public_key().to_hex()
            } else if json[a..b].contains("treasury") {
                treasury.clone()
            } else {
                key.clone()
            };
            json.replace_range(a..b, &format!("\"{k}\""));
        }
        let cfg: randprotocol_core::ledger::vesting::VestingConfig = serde_json::from_str(&json).expect("the example parses");
        assert_eq!(cfg.entries.len(), 2);
        let total = cfg.check().expect("the example is a valid section");
        assert_eq!(total, 23_000_000 * UNITS_PER_RAND, "18 M (the Founding Sale shape) + 5 M (a team grant)");
        let founding = &cfg.entries[0];
        const MONTH: u64 = 30 * 86_400_000;
        assert_eq!((founding.cliff_ms, founding.linear_ms, founding.step_ms), (12 * MONTH, 18 * MONTH, Some(MONTH)));
        let team = &cfg.entries[1];
        assert!(founding.revokers.is_empty() && founding.treasury.is_none(), "investor irrevocable");
        assert_eq!((team.revokers.len(), team.threshold, team.treasury.as_deref()), (3, Some(2), Some(treasury.as_str())), "team revocable, 2 of 3, to the treasury");
        // `rand-node genesis --vesting` reads the file through the same function the test does.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vesting.json");
        std::fs::write(&path, &json).unwrap();
        assert_eq!(read_vesting_config(&path).unwrap(), cfg);
        // A treasury whose ML-KEM key does not decode is an address nobody can seal a revoke's
        // note to: the core crate checks its length, the CLI its key.
        let junk = ShieldedAddress { pk: [1; 8], kem_ek: vec![0xff; randprotocol_core::notes::KEM_EK_BYTES] }.to_string();
        std::fs::write(&path, json.replace(&treasury, &junk)).unwrap();
        let err = format!("{:#}", read_vesting_config(&path).unwrap_err());
        assert!(err.contains("the treasury cannot be sealed to"), "{err}");
    }

    /// `docs/multisig.md` carries an example `multisig` section: it parses, passes
    /// `MultisigConfig::check`, and `rand-node genesis --multisig` reads it through the same function.
    /// The signer keys are `"<…>"` placeholders in the doc; a distinct real one stands in for each.
    #[test]
    fn the_documented_multisig_file_parses_and_validates() {
        let doc = include_str!("../../../docs/multisig.md");
        let start = doc.find("```json\n{\n  \"create_fee\"").expect("docs/multisig.md carries the example file");
        let body = &doc[start + "```json\n".len()..];
        let mut json = body[..body.find("```").unwrap()].to_string();
        let mut n = 0u8;
        while let Some(a) = json.find("\"<") {
            let b = a + json[a..].find(">\"").unwrap() + 2;
            n += 1;
            let k = Keypair::from_seed([30 + n; 32]).unwrap().public_key().to_hex();
            json.replace_range(a..b, &format!("\"{k}\""));
        }
        let cfg: randprotocol_core::ledger::multisig::MultisigConfig = serde_json::from_str(&json).expect("the example parses");
        assert_eq!(cfg.create_fee, UNITS_PER_RAND, "a 1 RAND create fee");
        assert_eq!(cfg.accounts.len(), 1);
        let total = cfg.check(20).expect("the example is a valid section");
        assert_eq!(total, 500_000_000 * UNITS_PER_RAND, "the treasury's 500 M RAND");
        let treasury = &cfg.accounts[0];
        assert_eq!((treasury.signers.len(), treasury.threshold), (6, 5), "5 of 6");
        // `rand-node genesis --multisig` reads the file through the same function the test does.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multisig.json");
        std::fs::write(&path, &json).unwrap();
        assert_eq!(read_multisig_config(&path, 20).unwrap(), cfg);
    }

    /// Audit v6, STAKE-3: `vesting revoke prepare` → `sign` (per revoker) → `submit` builds the
    /// action the ledger accepts — the treasury's note sealed by the first step, one message
    /// for every signer, the signatures in index order — and the treasury's wallet opens the
    /// note. One signature of a 2-of-3 entry is refused by the chain, as is a revoke paying any
    /// address but the entry's treasury.
    #[test]
    fn a_prepared_revoke_signed_by_a_threshold_is_the_revoke_the_ledger_accepts() {
        use randprotocol_core::ledger::vesting::{Class, VestingConfig, VestingEntryConfig, VestingError, VestingRegister};
        use randprotocol_core::ledger::TxError;
        let ex = ZkExecutor::new(FriProfile::Test);
        let treasury_key = SpendKey([9; 8]);
        let treasury = randprotocol_zkvm::address::address_of(&treasury_key.viewing_key());
        let revokers: Vec<Keypair> = (20..23u8).map(|i| Keypair::from_seed([i; 32]).unwrap()).collect();
        let mut ledger = pinned_genesis().build(&ex).unwrap().ledger;
        ledger.set_vesting(Some(VestingRegister::from_config(&VestingConfig {
            entries: vec![VestingEntryConfig {
                id: [1; 32],
                class: Class::Team,
                beneficiary: Keypair::from_seed([4; 32]).unwrap().public_key().clone(),
                revokers: revokers.iter().map(|k| k.public_key().clone()).collect(),
                threshold: Some(2),
                treasury: Some(treasury.to_string()),
                amount: 10 * UNITS_PER_RAND,
                start_ms: ledger.timestamp_ms(),
                cliff_ms: 0,
                linear_ms: 1_000_000,
                step_ms: None,
            }],
        })));
        let (chain_id, genesis, time) = (ledger.chain_id(), ledger.signing_domain().genesis, ledger.height() as u32);
        let unvested = 9 * UNITS_PER_RAND;
        let prepare = |to: &ShieldedAddress| {
            let mut p = RevokeProposal::new(chain_id, &genesis, &[1; 32], unvested, 0, to, time, EnvelopeFormat::Legacy).unwrap();
            p.revokers = revokers.iter().map(|k| k.address().to_base58()).collect();
            p.threshold = 2;
            // Through the file, as the three steps pass it.
            serde_json::from_str::<RevokeProposal>(&serde_json::to_string_pretty(&p).unwrap()).unwrap()
        };
        let p = prepare(&treasury);
        // Each revoker finds its own position in the file's list; a key outside it is told so.
        let sigs: Vec<String> = revokers.iter().map(|k| p.sign(k, None).unwrap()).collect();
        assert!(sigs[2].starts_with("2:"), "{}", &sigs[2][..8]);
        assert!(p.sign(&Keypair::from_seed([99; 32]).unwrap(), None).unwrap_err().to_string().contains("not among the revokers"));
        let tx = |action| randprotocol_core::Transaction { chain_id, bundle: None, action };
        let verdict = |t: &randprotocol_core::Transaction| match ledger.validate(t, &ex) {
            Err(TxError::Vesting(v)) => Err(v),
            Err(other) => panic!("only a vesting refusal is expected here, got {other:?}"),
            Ok(_) => Ok(()),
        };
        // 2 of 3, given out of order: accepted, the list in index order.
        let revoke = tx(p.action(&[sigs[2].clone(), sigs[0].clone()]).unwrap());
        let randprotocol_core::Action::RevokeVesting { signatures, r, envelope, .. } = &revoke.action else { panic!("a revoke") };
        assert_eq!(signatures.iter().map(|s| s.index).collect::<Vec<_>>(), [0, 2]);
        assert_eq!(verdict(&revoke), Ok(()));
        // The note is the one the treasury's wallet opens.
        let cm = ledger.derived_commitment(&revoke.action, &ex).expect("a revoke creates a note");
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(envelope)
            .open_as_receiver(cm, &treasury_key.viewing_key())
            .expect("the treasury's wallet opens the revoke's note");
        assert_eq!((opened.amount, opened.r), (unvested - randprotocol_core::gas::BUNDLE_BASE, *r));
        // 1 of 3 is refused by the chain; the same revoker twice, by `submit` itself.
        assert_eq!(verdict(&tx(p.action(&sigs[..1]).unwrap())), Err(VestingError::BelowThreshold { have: 1, need: 2 }));
        assert!(p.action(&[sigs[0].clone(), sigs[0].clone()]).unwrap_err().to_string().contains("given twice"));
        // A key signing under a position that is not its own.
        let misplaced = p.sign(&revokers[0], Some(1)).unwrap();
        assert_eq!(verdict(&tx(p.action(&[sigs[0].clone(), misplaced]).unwrap())), Err(VestingError::BadSignature));
        // Prepared for any other address — every revoker signing it — it is refused.
        let elsewhere = randprotocol_zkvm::address::address_of(&SpendKey([8; 8]).viewing_key());
        let q = prepare(&elsewhere);
        let all: Vec<String> = revokers.iter().map(|k| q.sign(k, None).unwrap()).collect();
        assert_eq!(verdict(&tx(q.action(&all).unwrap())), Err(VestingError::NotTheTreasury));
        // A file edited after it was signed is another message.
        let mut edited = p.clone();
        edited.unvested = (unvested - 1).to_string();
        assert_eq!(verdict(&tx(edited.action(&sigs[..2]).unwrap())), Err(VestingError::BadSignature));
    }

    /// Multisig (spec §5): the note `rand-node multisig pay prepare` seals for a payout is the
    /// note the ledger derives for it (`payout_commitment`: the recipient's `pk`, `PROGRAM_FROM`,
    /// the amount, the asset, the action's `time`, the sealed blinding) — and the recipient's
    /// wallet opens it.
    #[test]
    fn the_cli_payout_note_is_the_note_the_ledger_derives() {
        use randprotocol_core::ledger::program_state::{payout_commitment, Payout};
        let payee = SpendKey([9; 8]);
        let to = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let ex = ZkExecutor::new(FriProfile::Test);
        let (amount, asset, time) = (3 * UNITS_PER_RAND, 0, 77);
        let (note, envelope) = sealed_payout_note(&to, amount, asset, time, EnvelopeFormat::Legacy).unwrap();
        let payout = Payout { asset, amount, recipient: to.clone(), r: note.r, envelope: envelope.clone() };
        let cm = payout_commitment(&payout, time, &ex);
        assert_eq!(cm, note.commitment(), "the CLI's note is the chain's");
        assert_ne!(payout_commitment(&payout, time + 1, &ex), cm, "stamped with the action's time");
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&envelope)
            .open_as_receiver(cm, &payee.viewing_key())
            .expect("the recipient's wallet opens its payout");
        assert_eq!(opened, note);
        assert_eq!((opened.amount, opened.asset), (amount, asset));
        // A token payout is the same note at its asset.
        let (tnote, tenv) = sealed_payout_note(&to, 5, 7, time, EnvelopeFormat::Legacy).unwrap();
        let tpay = Payout { asset: 7, amount: 5, recipient: to.clone(), r: tnote.r, envelope: tenv };
        assert_eq!(payout_commitment(&tpay, time, &ex), tnote.commitment());
    }

    /// `rand-node multisig id` derives exactly the id the ledger keys the account by, and refuses
    /// a signer set the chain would refuse.
    #[test]
    fn multisig_id_derives_what_the_ledger_derives() {
        use randprotocol_core::ledger::multisig::account_id;
        let keys: Vec<PublicKey> = (1..=3u8).map(|i| Keypair::from_seed([i; 32]).unwrap().public_key().clone()).collect();
        let hexes: Vec<String> = keys.iter().map(|k| k.to_hex()).collect();
        let salt = hex::encode([7u8; 32]);
        assert_eq!(multisig_id(20, &salt, 2, &hexes).unwrap(), account_id(20, &[7; 32], 2, &keys));
        // The core crate's known-answer vector, through the CLI's parsing.
        assert_eq!(hex::encode(multisig_id(20, &salt, 2, &hexes).unwrap()), "fedc03921236f89e18ffe73a692892e18fb1d7198db3d19e2d9ce31828f4da7c");
        assert_ne!(multisig_id(21, &salt, 2, &hexes).unwrap(), multisig_id(20, &salt, 2, &hexes).unwrap(), "the chain is in the id");
        assert!(multisig_id(20, &salt, 4, &hexes).unwrap_err().to_string().contains("threshold"));
        assert!(multisig_id(20, "abcd", 2, &hexes).unwrap_err().to_string().contains("salt"));
        assert!(multisig_id(20, &salt, 1, &["zz".to_string()]).is_err());
    }

    /// A ledger from the pinned genesis with a `multisig` section: one 2-of-3 account over the
    /// keys seeded 20..23, holding 10 RAND.
    fn multisig_ledger(ex: &ZkExecutor) -> (randprotocol_core::ledger::Ledger, [u8; 32], Vec<Keypair>) {
        use randprotocol_core::ledger::multisig::{MultisigAccountConfig, MultisigConfig, MultisigRegister};
        let signers: Vec<Keypair> = (20..23u8).map(|i| Keypair::from_seed([i; 32]).unwrap()).collect();
        let mut ledger = pinned_genesis().build(ex).unwrap().ledger;
        let account = MultisigAccountConfig {
            salt: [5; 32],
            signers: signers.iter().map(|k| k.public_key().clone()).collect(),
            threshold: 2,
            balance: 10 * UNITS_PER_RAND,
        };
        let id = account.id(ledger.chain_id());
        ledger.set_multisig(Some(MultisigRegister::from_config(&MultisigConfig { create_fee: 0, accounts: vec![account], max_accounts: None }, ledger.chain_id())));
        (ledger, id, signers)
    }

    /// A token payout is typed and shown in the token's own decimals, not RAND's nine: `500` of a
    /// 6-decimal token is 500 000 000 units, and the proposal file carries the decimals and the
    /// symbol so the offline `sign` shows the same figure. A file without them (or a RAND payout)
    /// still reads unambiguously.
    #[test]
    fn a_token_payout_is_parsed_and_shown_in_the_tokens_own_decimals() {
        let units = payout_units("500", 7, 6).unwrap();
        assert_eq!(units, 500_000_000);
        assert!(payout_units("1.0000001", 7, 6).is_err(), "more digits than the token carries");
        assert_eq!(payout_units("2", 0, 6).unwrap(), 2 * UNITS_PER_RAND, "RAND is always nine decimals");
        let to = randprotocol_zkvm::address::address_of(&SpendKey([9; 8]).viewing_key());
        let mut p = PayProposal::new(1, &randprotocol_core::Hash([1; 32]), &[2; 32], 0, 0, &[(to.clone(), units, 7), (to, UNITS_PER_RAND, 0)], EnvelopeFormat::Legacy).unwrap();
        p.set_units(&[(7, (6, "zUSD".to_string()))].into()).unwrap();
        let p: PayProposal = serde_json::from_str(&serde_json::to_string_pretty(&p).unwrap()).unwrap();
        assert_eq!(p.pays[0].shown(), "500.000000 zUSD (500000000 units)");
        assert_eq!(p.pays[1].shown(), "1.000000000 RAND (1000000000 units)");
        // A file written before the fields existed: RAND is still RAND, a token is shown in units.
        let mut old = p.clone();
        for pay in &mut old.pays {
            (pay.decimals, pay.symbol) = (None, None);
        }
        let old: PayProposal = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert_eq!(old.pays[0].shown(), "500000000 units of asset 7 (no decimals recorded)");
        assert_eq!(old.pays[1].shown(), "1.000000000 RAND (1000000000 units)");
    }

    /// Multisig (spec §7): `multisig pay prepare` → `sign` (per signer) → `submit` builds the
    /// action the ledger accepts — the payout notes sealed by the first step, one message for
    /// every signer, the signatures in index order — and the recipient's wallet opens the note.
    #[test]
    fn a_prepared_pay_signed_by_a_threshold_is_the_pay_the_ledger_accepts() {
        use randprotocol_core::ledger::multisig::MultisigError;
        use randprotocol_core::ledger::TxError;
        let ex = ZkExecutor::new(FriProfile::Test);
        let (ledger, id, signers) = multisig_ledger(&ex);
        let payee = SpendKey([9; 8]);
        let to = randprotocol_zkvm::address::address_of(&payee.viewing_key());
        let (chain_id, genesis, time) = (ledger.chain_id(), ledger.signing_domain().genesis, ledger.height() as u32);
        let amount = 4 * UNITS_PER_RAND;
        let mut p = PayProposal::new(chain_id, &genesis, &id, 0, time, &[(to.clone(), amount, 0)], EnvelopeFormat::Legacy).unwrap();
        p.signers = signers.iter().map(|k| k.public_key().to_hex()).collect();
        p.threshold = 2;
        let p: PayProposal = serde_json::from_str(&serde_json::to_string_pretty(&p).unwrap()).unwrap();
        let sigs: Vec<String> = signers.iter().map(|k| p.sign(k, None).unwrap()).collect();
        assert!(sigs[2].starts_with("2:"), "{}", &sigs[2][..8]);
        assert!(p.sign(&Keypair::from_seed([99; 32]).unwrap(), None).unwrap_err().to_string().contains("not among the signers"));
        let tx = |action| randprotocol_core::Transaction { chain_id, bundle: None, action };
        let verdict = |t: &randprotocol_core::Transaction| match ledger.validate(t, &ex) {
            Err(TxError::Multisig(m)) => Err(m),
            Err(other) => panic!("only a multisig refusal is expected here, got {other:?}"),
            Ok(_) => Ok(()),
        };
        // 2 of 3, out of order: accepted, the list in index order.
        let pay = tx(p.action(&[sigs[2].clone(), sigs[0].clone()]).unwrap());
        let randprotocol_core::Action::MultisigPay { signatures, pays, .. } = &pay.action else { panic!("a pay") };
        assert_eq!(signatures.iter().map(|s| s.index).collect::<Vec<_>>(), [0, 2]);
        assert_eq!(verdict(&pay), Ok(()));
        let cm = ledger.derived_commitment(&pay.action, &ex).expect("a pay creates a note");
        let (_, opened) = randprotocol_zkvm::address::envelope_from_core(&pays[0].envelope)
            .open_as_receiver(cm, &payee.viewing_key())
            .expect("the recipient's wallet opens the payout");
        assert_eq!((opened.amount, opened.r), (amount, pays[0].r));
        // 1 of 3 is refused by the chain; the same signer twice, by `submit` itself.
        assert_eq!(verdict(&tx(p.action(&sigs[..1]).unwrap())), Err(MultisigError::BelowThreshold { have: 1, need: 2 }));
        assert!(p.action(&[sigs[0].clone(), sigs[0].clone()]).unwrap_err().to_string().contains("given twice"));
        // A key signing under a position that is not its own.
        let misplaced = p.sign(&signers[0], Some(1)).unwrap();
        assert_eq!(verdict(&tx(p.action(&[sigs[0].clone(), misplaced]).unwrap())), Err(MultisigError::BadSignature(1)));
        // A file edited after it was signed is another message.
        let mut edited = p.clone();
        edited.pays[0].amount = (amount - 1).to_string();
        assert_eq!(verdict(&tx(edited.action(&sigs[..2]).unwrap())), Err(MultisigError::BadSignature(0)));
    }

    /// The rotate's three steps: the current set signs the new set and threshold; the ledger
    /// accepts a threshold of them, refuses fewer, and refuses a signature by a new key or an
    /// edited file.
    #[test]
    fn a_prepared_rotate_signed_by_a_threshold_is_the_rotate_the_ledger_accepts() {
        use randprotocol_core::ledger::multisig::MultisigError;
        use randprotocol_core::ledger::TxError;
        let ex = ZkExecutor::new(FriProfile::Test);
        let (ledger, id, signers) = multisig_ledger(&ex);
        let (chain_id, genesis) = (ledger.chain_id(), ledger.signing_domain().genesis);
        let new: Vec<Keypair> = (30..32u8).map(|i| Keypair::from_seed([i; 32]).unwrap()).collect();
        let new_keys: Vec<PublicKey> = new.iter().map(|k| k.public_key().clone()).collect();
        let mut p = RotateProposal::new(chain_id, &genesis, &id, 0, &new_keys, 2).unwrap();
        p.signers = signers.iter().map(|k| k.public_key().to_hex()).collect();
        p.threshold = 2;
        let p: RotateProposal = serde_json::from_str(&serde_json::to_string_pretty(&p).unwrap()).unwrap();
        assert!(RotateProposal::new(chain_id, &genesis, &id, 0, &new_keys, 3).unwrap_err().to_string().contains("threshold"), "a set the chain refuses is refused at prepare");
        let sigs: Vec<String> = signers.iter().map(|k| p.sign(k, None).unwrap()).collect();
        assert!(p.sign(&new[0], None).unwrap_err().to_string().contains("not among the signers"));
        let tx = |action| randprotocol_core::Transaction { chain_id, bundle: None, action };
        let verdict = |t: &randprotocol_core::Transaction| match ledger.validate(t, &ex) {
            Err(TxError::Multisig(m)) => Err(m),
            Err(other) => panic!("only a multisig refusal is expected here, got {other:?}"),
            Ok(_) => Ok(()),
        };
        let rotate = tx(p.action(&[sigs[1].clone(), sigs[0].clone()]).unwrap());
        let randprotocol_core::Action::MultisigRotate { signatures, signers: set, threshold, .. } = &rotate.action else { panic!("a rotate") };
        assert_eq!(signatures.iter().map(|s| s.index).collect::<Vec<_>>(), [0, 1]);
        assert_eq!((set, *threshold), (&new_keys, 2));
        assert_eq!(verdict(&rotate), Ok(()));
        assert_eq!(verdict(&tx(p.action(&sigs[2..]).unwrap())), Err(MultisigError::BelowThreshold { have: 1, need: 2 }));
        assert!(p.action(&[sigs[1].clone(), sigs[1].clone()]).unwrap_err().to_string().contains("given twice"));
        // A new key cannot sign its own admission in an old key's place.
        let by_new = p.sign(&new[0], Some(1)).unwrap();
        assert_eq!(verdict(&tx(p.action(&[sigs[0].clone(), by_new]).unwrap())), Err(MultisigError::BadSignature(1)));
        let mut edited = p.clone();
        edited.new_threshold = 1;
        assert_eq!(verdict(&tx(edited.action(&sigs[..2]).unwrap())), Err(MultisigError::BadSignature(0)));
    }

    /// Two allocations of the same amount to the same address are two different notes. A
    /// deterministic commitment would let anyone confirm a guess at a genesis note's owner and
    /// value by recomputing it, which is the property the whole scheme exists to deny.
    #[test]
    fn deposit_notes_are_never_the_same_note_twice() {
        let addr = pinned_payee().to_string();
        let a = deposit_note(&addr, 5, EnvelopeFormat::Legacy).unwrap();
        let b = deposit_note(&addr, 5, EnvelopeFormat::Legacy).unwrap();
        assert_eq!(a.amount, b.amount);
        assert_ne!(a.cm, b.cm, "genesis notes must carry fresh commitment randomness");
        assert_ne!(a.envelope.kem_ct, b.envelope.kem_ct, "a fresh KEM ciphertext per note");
        // Anything that is not a shielded address is refused, with the address in the message.
        let err = deposit_note("not-an-address", 1, EnvelopeFormat::Legacy).unwrap_err().to_string();
        assert!(err.contains("not-an-address"), "{err}");
    }
}

#[cfg(test)]
mod prune_flag_tests {
    use super::*;

    #[test]
    fn the_flag_takes_minutes_hours_and_days() {
        assert_eq!(parse_prune_history("24h").unwrap(), Duration::from_secs(24 * 3600));
        assert_eq!(parse_prune_history("2d").unwrap(), Duration::from_secs(2 * 86_400));
        assert_eq!(parse_prune_history("90m").unwrap(), Duration::from_secs(90 * 60));
    }

    #[test]
    fn the_flag_refuses_under_an_hour_and_bad_syntax() {
        assert_eq!(parse_prune_history("59m").unwrap_err(), "prune-history must be at least 1h");
        assert!(parse_prune_history("24").unwrap_err().contains("<n>m, <n>h or <n>d"));
        assert!(parse_prune_history("h").unwrap_err().contains("<n>m, <n>h or <n>d"));
        assert!(parse_prune_history("0h").unwrap_err().contains("at least 1h"));
        assert!(parse_prune_history("24ｈ").unwrap_err().contains("<n>m, <n>h or <n>d"));
    }

    #[test]
    fn run_defaults_to_the_spec_prices_and_zero_means_no_policy() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["rand-node", "run", "--datadir", "/tmp/x", "--key", "/tmp/k"]).unwrap();
        let Cmd::Run { gas_price, byte_price, .. } = cli.cmd else { panic!("run") };
        assert_eq!((gas_price, byte_price), (100, 800));
        assert_eq!(randprotocol_core::gas::GasPolicy::from_prices(gas_price, byte_price), Some(randprotocol_core::gas::GasPolicy::DEFAULT));
        let cli = Cli::try_parse_from(["rand-node", "run", "--datadir", "/tmp/x", "--key", "/tmp/k", "--gas-price", "0", "--byte-price", "0"]).unwrap();
        let Cmd::Run { gas_price, byte_price, .. } = cli.cmd else { panic!("run") };
        assert_eq!(randprotocol_core::gas::GasPolicy::from_prices(gas_price, byte_price), None);
    }

    /// RPC-201, the owner's decision of 2026-11-05: `rand_getScanLeaves` is served by default
    /// until v0.9.0 and refused by default from it. The default follows the release's own
    /// version, so the flip needs no code change at the bump; either flag overrides it, and the
    /// two together are refused at the command line.
    #[test]
    fn rpc201_scan_leaves_is_refused_by_default_from_v0_9_0() {
        use clap::Parser;
        for v in ["0.8.6", "0.8.99", "0.8.7-rc1"] {
            assert!(!scan_leaves_refused(false, false, v), "{v}: served by default");
            assert!(scan_leaves_refused(true, false, v), "{v}: --disable-scan-leaves");
            assert!(!scan_leaves_refused(false, true, v), "{v}: --enable-scan-leaves changes nothing");
        }
        for v in ["0.9.0", "0.9.0-rc1", "0.10.2", "1.0.0"] {
            assert!(scan_leaves_refused(false, false, v), "{v}: refused by default");
            assert!(scan_leaves_refused(true, false, v), "{v}");
            assert!(!scan_leaves_refused(false, true, v), "{v}: --enable-scan-leaves serves it");
        }
        assert!(scan_leaves_refused(false, false, "not a version"), "unreadable: the private default");
        // This build: before v0.9.0 the method is served unless disabled.
        assert_eq!(scan_leaves_refused(false, false, env!("CARGO_PKG_VERSION")), !env!("CARGO_PKG_VERSION").starts_with("0.8."));
        let run = |extra: &[&str]| Cli::try_parse_from(["rand-node", "run", "--datadir", "/tmp/x", "--key", "/tmp/k"].into_iter().chain(extra.iter().copied()));
        let Cmd::Run { enable_scan_leaves, .. } = run(&["--enable-scan-leaves"]).unwrap().cmd else { panic!("run") };
        assert!(enable_scan_leaves);
        assert!(run(&["--enable-scan-leaves", "--disable-scan-leaves"]).is_err(), "one or the other");
    }

    /// RPC-201: `--disable-scan-leaves` parses, and its absence serves the method (the default
    /// until the next minor).
    #[test]
    fn disable_scan_leaves_is_off_by_default_and_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["rand-node", "run", "--datadir", "/tmp/x", "--key", "/tmp/k"]).unwrap();
        let Cmd::Run { disable_scan_leaves, .. } = cli.cmd else { panic!("run") };
        assert!(!disable_scan_leaves);
        let cli = Cli::try_parse_from(["rand-node", "run", "--datadir", "/tmp/x", "--key", "/tmp/k", "--disable-scan-leaves"]).unwrap();
        let Cmd::Run { disable_scan_leaves, .. } = cli.cmd else { panic!("run") };
        assert!(disable_scan_leaves);
    }
}
