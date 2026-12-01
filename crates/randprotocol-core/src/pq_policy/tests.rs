//! The scheme policy (issue #213): the role table, and the transaction walk before, at and after
//! an activation height. Ledger- and consensus-level checks live with their fixtures
//! (`consensus::tests`, `genesis::tests`).

use super::*;
use crate::bridge::PqSignature;
use crate::crypto::{Keypair, SigScheme};
use crate::notes::Envelope;
use crate::types::actions::{Registration, SignerSignature};

const ACTIVATION: u64 = 100;
const TAGGED: [SigScheme; 3] = [SigScheme::MlDsa44, SigScheme::MlDsa65, SigScheme::MlDsa87];

fn key(scheme: SigScheme, seed: u8) -> Keypair {
    Keypair::from_seed_with(scheme, [seed; 32]).unwrap()
}

fn tx(action: Action) -> Transaction {
    Transaction { chain_id: 1, bundle: None, action }
}

fn env() -> Envelope {
    Envelope { kem_ct: vec![1; 8], to_receiver: vec![], to_sender: vec![], body: vec![2; 8] }
}

/// Unscheduled: Dilithium2 for every role at every height, nothing else anywhere.
#[test]
fn unscheduled_is_dilithium2_only() {
    let p = PqPolicy::with_activation(None);
    assert_eq!(PqPolicy::unscheduled(), p);
    assert_eq!(CHAIN_22_PQ_AGILITY_HEIGHT, None, "nothing activates by itself");
    assert_eq!(PqPolicy::for_genesis(CHAIN_22_GENESIS), p, "chain 22's row is unscheduled");
    for role in KeyRole::ALL {
        for h in [0, 1, ACTIVATION, u64::MAX] {
            assert!(p.allowed(role, SigScheme::Dilithium2, h));
            for s in TAGGED {
                assert!(!p.allowed(role, s, h), "{role:?} {s} at {h}");
            }
        }
    }
    assert!(!p.is_active(u64::MAX));
}

/// Scheduled: below the height Dilithium2 only; from it (inclusive) every ML-DSA level for every
/// role but `MsAuthSigner`, which stays Dilithium2-only at every height.
#[test]
fn from_the_activation_height_every_role_but_msauth_takes_ml_dsa() {
    let p = PqPolicy::with_activation(Some(ACTIVATION));
    for role in KeyRole::ALL {
        assert!(p.allowed(role, SigScheme::Dilithium2, 0));
        assert!(p.allowed(role, SigScheme::Dilithium2, u64::MAX));
        for s in TAGGED {
            assert!(!p.allowed(role, s, 0));
            assert!(!p.allowed(role, s, ACTIVATION - 1), "the block before the height");
            let after = role != KeyRole::MsAuthSigner;
            assert_eq!(p.allowed(role, s, ACTIVATION), after, "{role:?} {s} at the height");
            assert_eq!(p.allowed(role, s, u64::MAX), after);
        }
    }
}

/// One transaction per signing role, every key and signature ML-DSA-65: each is refused under an
/// unscheduled policy and in the block before the height, naming the role, and passes from the
/// height on. The same actions signed with Dilithium2 pass everywhere.
#[test]
fn tagged_keys_and_signatures_are_refused_until_activation() {
    use crate::bridge::PQ_COSIGN_DOMAIN;
    let cases = |s: SigScheme| -> Vec<(KeyRole, Transaction)> {
        let k = key(s, 1);
        let sig = k.sign(b"anything");
        let reg = Registration { public_key: k.public_key().clone(), payout: crate::notes::ShieldedAddress { pk: [1; 8], kem_ek: vec![1; 8] }, signature: sig.clone() };
        let guardian = k.sign(PQ_COSIGN_DOMAIN).as_bytes().to_vec();
        vec![
            (KeyRole::Validator, Transaction::mint(1, [1; 8], 0, [1; 8], env(), 1, &k, &crate::confidential::StubExecutor)),
            (KeyRole::Validator, tx(Action::Bond { validator: k.address(), amount: 1, registration: Some(reg) })),
            (KeyRole::Validator, tx(Action::Unbond { validator: k.address(), amount: 1, nonce: 0, signature: sig.clone() })),
            (KeyRole::Validator, tx(Action::AdmitValidator { candidate: k.public_key().clone(), signatures: vec![] })),
            (KeyRole::Validator, tx(Action::SetRandPrice { price_micros_per_rand: 1, nonce: 1, votes: vec![(k.public_key().clone(), sig.clone())] })),
            (KeyRole::Guardian, tx(Action::UnpauseMints { nonce: 0, pq_signatures: vec![PqSignature { index: 0, signature: guardian.clone() }] })),
            (KeyRole::Guardian, tx(Action::RotatePqGuardians { new_pq_guardians: vec![k.public_key().clone()], nonce: 0, pq_signatures: vec![] })),
            (
                KeyRole::Guardian,
                tx(Action::RotatePqGuardiansV2 { new_pq_guardians: vec![], possession: vec![guardian.clone()], nonce: 0, pq_signatures: vec![] }),
            ),
            (KeyRole::PauseKey, tx(Action::PauseMints { nonce: 0, signature: sig.clone() })),
            (KeyRole::PauseKey, tx(Action::RotatePauseKeyV2 { new_pause_key: k.public_key().clone(), possession: vec![], nonce: 0, pq_signatures: vec![] })),
            (KeyRole::PauseKey, tx(Action::CancelRotation { kind: 0, nonce: 0, signature: sig.clone() })),
            (KeyRole::MultisigSigner, tx(Action::CreateMultisig { salt: [0; 32], signers: vec![k.public_key().clone()], threshold: 1 })),
            (
                KeyRole::MultisigSigner,
                tx(Action::MultisigPay { account: [0; 32], nonce: 0, time: 0, pays: vec![], signatures: vec![SignerSignature { index: 0, signature: sig.clone() }] }),
            ),
            (KeyRole::Account, tx(Action::SetAuthority { asset: 2, new: Some(k.public_key().clone()), nonce: 0, signature: Signature::empty() })),
            (KeyRole::Account, tx(Action::UnbondVested { entry: [0; 32], amount: 1, nonce: 0, signature: sig.clone() })),
            (KeyRole::Account, tx(Action::PerpCancel { account: [0; 8], nonce: 0, target: 0, signature: sig.clone() })),
            (KeyRole::Aggregator, tx(Action::UnbondAggregator { aggregator: k.address(), nonce: 0, signature: sig.clone() })),
        ]
    };
    let unscheduled = PqPolicy::with_activation(None);
    let scheduled = PqPolicy::with_activation(Some(ACTIVATION));
    for (role, t) in cases(SigScheme::MlDsa65) {
        for (p, h) in [(unscheduled, 0), (unscheduled, u64::MAX), (scheduled, 0), (scheduled, ACTIVATION - 1)] {
            match check_transaction(&p, &t, h) {
                Err(PqPolicyError::NotAllowed { role: r, scheme, height, .. }) => {
                    assert_eq!((r, scheme, height), (role, SigScheme::MlDsa65, h), "{:?}", t.action)
                }
                Ok(()) => panic!("admitted before activation: {:?}", t.action),
                Err(e @ (PqPolicyError::BelowLevel3 { .. } | PqPolicyError::NotHybrid { .. })) => {
                    panic!("the stateless walk has no level 3: {e}")
                }
            }
        }
        assert_eq!(check_transaction(&scheduled, &t, ACTIVATION), Ok(()), "{:?}", t.action);
        assert_eq!(check_transaction(&scheduled, &t, u64::MAX), Ok(()));
    }
    for (_, t) in cases(SigScheme::Dilithium2) {
        for (p, h) in [(unscheduled, 0), (scheduled, 0), (scheduled, ACTIVATION)] {
            assert_eq!(check_transaction(&p, &t, h), Ok(()), "{:?}", t.action);
        }
    }
}

/// Bytes that are no scheme's encoding are left to the rule that has always refused them (a
/// length check, a failed verify), so their refusal keeps its error.
#[test]
fn malformed_bytes_are_not_the_policys_to_refuse() {
    let p = PqPolicy::with_activation(None);
    let junk: Signature = bincode::deserialize(&bincode::serialize(&vec![0x03u8; 7]).unwrap()).unwrap();
    assert_eq!(check_transaction(&p, &tx(Action::PauseMints { nonce: 0, signature: junk }), 0), Ok(()));
    let t = tx(Action::UnpauseMints { nonce: 0, pq_signatures: vec![PqSignature { index: 0, signature: vec![0; 2421] }] });
    assert_eq!(check_transaction(&p, &t, 0), Ok(()), "2 421 zero bytes are no ML-DSA-44 signature (the tag is 0x00)");
}

/// The perps trading key enters state unsigned and chain 22 accepts any bytes there, so it is
/// held to the policy only from activation — before it a deposit to a tagged key is what it was
/// (and the account can sign nothing: its order is refused).
#[test]
fn a_perp_deposit_key_is_checked_from_activation_only() {
    let p = PqPolicy::with_activation(Some(ACTIVATION));
    let k = key(SigScheme::MlDsa65, 4);
    let deposit = tx(Action::PerpDeposit { trading_key: k.public_key().clone() });
    assert_eq!(check_transaction(&PqPolicy::with_activation(None), &deposit, 0), Ok(()));
    assert_eq!(check_transaction(&p, &deposit, ACTIVATION - 1), Ok(()));
    assert_eq!(check_transaction(&p, &deposit, ACTIVATION), Ok(()));
    let cancel = tx(Action::PerpCancel { account: [0; 8], nonce: 0, target: 0, signature: k.sign(b"x") });
    assert!(check_transaction(&p, &cancel, ACTIVATION - 1).is_err());
}

/// The activation is keyed by genesis hash (the hardening table's shape): chain 22's row is
/// listed and unscheduled, and every genesis without a row — a devnet, a replay, a test chain
/// reusing id 22 — is unscheduled.
#[test]
fn the_activation_is_keyed_by_genesis_hash() {
    for (chain, hash, height) in PQ_AGILITY_ACTIVATIONS {
        assert_eq!(hash.len(), 64, "chain {chain}");
        assert_eq!(pq_agility_activation(hash), height);
        let kem = pq_kem_activation(hash);
        assert_eq!(PqPolicy::for_genesis(hash), PqPolicy::with_activation(height).with_kem_activation(kem));
    }
    for (chain, hash, kem) in PQ_KEM_ACTIVATIONS {
        assert_eq!(pq_kem_activation(hash), kem, "chain {chain}");
        assert!(PQ_AGILITY_ACTIVATIONS.iter().any(|(c, h, _)| (*c, *h) == (chain, hash)), "chain {chain} has an agility row");
    }
    assert_eq!(PQ_AGILITY_ACTIVATIONS[0], (22, CHAIN_22_GENESIS, CHAIN_22_PQ_AGILITY_HEIGHT));
    assert_eq!(pq_agility_activation(CHAIN_22_GENESIS), None);
    let other = "00".repeat(32);
    assert_eq!(pq_agility_activation(&other), None);
    assert_eq!(PqPolicy::for_genesis(&other), PqPolicy::unscheduled());
    assert_eq!(PQ_KEM_ACTIVATIONS[0], (22, CHAIN_22_GENESIS, CHAIN_22_PQ_KEM_HEIGHT));
    assert_eq!(pq_kem_activation(CHAIN_22_GENESIS), None);
    assert_eq!(pq_kem_activation(&other), None);
    assert_eq!(PqPolicy::for_genesis(CHAIN_22_GENESIS).kem_gate(u64::MAX), KemGate::Never, "chain 22: never, as main");
}

/// A refusal is `never` exactly when the policy allows the scheme for the role at no height:
/// every tagged refusal under an unscheduled policy, the msauth role's at every height, and none
/// that only waits for a scheduled activation.
#[test]
fn a_refusal_says_whether_the_scheme_is_ever_allowed() {
    let k = key(SigScheme::MlDsa65, 9);
    let pause = tx(Action::PauseMints { nonce: 0, signature: k.sign(b"x") });
    let never = |p: &PqPolicy, h| check_transaction(p, &pause, h).unwrap_err().never();
    assert!(never(&PqPolicy::unscheduled(), 0));
    assert!(never(&PqPolicy::unscheduled(), u64::MAX));
    assert!(!never(&PqPolicy::with_activation(Some(ACTIVATION)), ACTIVATION - 1), "scheduled, not reached");
    assert_eq!(check_transaction(&PqPolicy::with_activation(Some(ACTIVATION)), &pause, ACTIVATION), Ok(()));
    let p = PqPolicy::with_activation(Some(0));
    let e = p.check_key(KeyRole::MsAuthSigner, k.public_key(), 5).unwrap_err();
    assert!(e.never(), "the msauth role takes ML-DSA at no height");
    assert!(e.to_string().contains("nor at any height"), "{e}");
}

// ------------------------------------------------------------------ level 3 (issue #214)

const LEVEL3: u64 = 200;

/// A state that holds the keys it is given, per role (active), the register rows it is given
/// (any stake), and one custody account.
#[derive(Default)]
struct Held {
    keys: Vec<(Level3Role, PublicKey)>,
    custody: Option<([u8; 32], Vec<PublicKey>)>,
    rows: Vec<PublicKey>,
}

impl KeysInState for Held {
    fn holds(&self, role: Level3Role, key: &PublicKey) -> bool {
        self.keys.iter().any(|(r, k)| *r == role && k == key)
    }
    fn validator_key(&self, validator: &crate::crypto::Address) -> Option<PublicKey> {
        self.rows.iter().find(|k| k.address() == *validator).cloned()
    }
    fn custody_signers(&self, account: &[u8; 32]) -> Option<Vec<PublicKey>> {
        self.custody.as_ref().filter(|(id, _)| id == account).map(|(_, s)| s.clone())
    }
}

fn pk(scheme: SigScheme, seed: u8) -> PublicKey {
    key(scheme, seed).public_key().clone()
}

fn level3_policy() -> PqPolicy {
    PqPolicy::with_activation(Some(ACTIVATION)).with_level3(Some(LEVEL3))
}

/// Unscheduled everywhere: this build has no level-3 height, and a policy without one (or with
/// one but no activation) never holds a key to it.
#[test]
fn level3_is_unscheduled_and_needs_the_activation() {
    assert_eq!(CHAIN_22_PQ_LEVEL3_HEIGHT, None, "nothing activates by itself");
    assert_eq!(PqPolicy::for_genesis(CHAIN_22_GENESIS).level3(), None, "chain 22's row is unscheduled");
    assert_eq!(pq_level3_activation(&"00".repeat(32)), None, "no row: unscheduled");
    assert_eq!(PqPolicy::unscheduled().level3(), None);
    let legacy = pk(SigScheme::Dilithium2, 1);
    for p in [PqPolicy::unscheduled(), PqPolicy::with_activation(Some(0)), PqPolicy::with_activation(None).with_level3(Some(0))] {
        for h in [0, LEVEL3, u64::MAX] {
            assert!(!p.level3_active(h), "{p:?} at {h}");
            assert_eq!(p.check_new_key(Level3Role::Validator, &legacy, h), Ok(()));
        }
    }
    let p = level3_policy();
    assert!(!p.level3_active(LEVEL3 - 1) && p.level3_active(LEVEL3) && p.level3_active(u64::MAX));
    // Below the activation a level-3 height has nothing to hold: no ML-DSA scheme is allowed.
    assert!(!PqPolicy::with_activation(Some(500)).with_level3(Some(LEVEL3)).level3_active(LEVEL3));
    assert!(SigScheme::ALL
        .iter()
        .filter(|s| PqPolicy::level3_scheme(**s))
        .eq([SigScheme::MlDsa65, SigScheme::MlDsa87, SigScheme::HybridMlDsa65SlhDsa128s].iter()));
}

/// One transaction per way a key enters a level-3 role. At the level-3 height a Dilithium2 or
/// ML-DSA-44 key is refused naming the role; an ML-DSA-65 or -87 key passes; and the block before
/// the height takes them all.
#[test]
fn from_the_level3_height_a_new_key_must_be_ml_dsa_65_or_87() {
    let custody_id = crate::ledger::multisig::account_id(1, &[5; 32], 5, &[]);
    let cases = |s: SigScheme| -> Vec<(Level3Role, Transaction)> {
        let k = pk(s, 9);
        let reg = Registration { public_key: k.clone(), payout: crate::notes::ShieldedAddress { pk: [1; 8], kem_ek: vec![1; 8] }, signature: Signature::empty() };
        let create_signers = vec![k.clone()];
        vec![
            (Level3Role::Validator, tx(Action::Bond { validator: k.address(), amount: 1, registration: Some(reg.clone()) })),
            (
                Level3Role::Validator,
                tx(Action::BondVested { entry: [0; 32], validator: k.address(), amount: 1, registration: Some(reg), nonce: 0, signature: Signature::empty() }),
            ),
            (Level3Role::Validator, tx(Action::AdmitValidator { candidate: k.clone(), signatures: vec![] })),
            (Level3Role::Guardian, tx(Action::RotatePqGuardians { new_pq_guardians: vec![k.clone()], nonce: 0, pq_signatures: vec![] })),
            (Level3Role::Guardian, tx(Action::RotatePqGuardiansV2 { new_pq_guardians: vec![k.clone()], possession: vec![], nonce: 0, pq_signatures: vec![] })),
            (Level3Role::PauseKey, tx(Action::RotatePauseKey { new_pause_key: k.clone(), nonce: 0, pq_signatures: vec![] })),
            (Level3Role::PauseKey, tx(Action::RotatePauseKeyV2 { new_pause_key: k.clone(), possession: vec![], nonce: 0, pq_signatures: vec![] })),
            (
                Level3Role::CustodySigner,
                tx(Action::CreateMultisig { salt: [5; 32], signers: create_signers, threshold: 5 }),
            ),
            (
                Level3Role::CustodySigner,
                tx(Action::MultisigRotate { account: custody_id, nonce: 0, signers: vec![k.clone()], threshold: 1, signatures: vec![] }),
            ),
        ]
    };
    let p = level3_policy();
    for s in [SigScheme::Dilithium2, SigScheme::MlDsa44, SigScheme::MlDsa65, SigScheme::MlDsa87] {
        for (role, t) in cases(s) {
            // The created account's id depends on its signers: list exactly that id as custody.
            let id = match &t.action {
                Action::CreateMultisig { salt, signers, threshold } => crate::ledger::multisig::account_id(t.chain_id, salt, *threshold, signers),
                _ => custody_id,
            };
            let state = Held { keys: vec![], custody: Some((id, vec![])), rows: vec![] };
            assert_eq!(check_new_keys(&p, &t, LEVEL3 - 1, &state), Ok(()), "{s} below the height: {:?}", t.action);
            let at = check_new_keys(&p, &t, LEVEL3, &state);
            if PqPolicy::level3_scheme(s) {
                assert_eq!(at, Ok(()), "{s}: {:?}", t.action);
            } else {
                assert_eq!(at, Err(PqPolicyError::BelowLevel3 { role, scheme: s, height: LEVEL3 }), "{:?}", t.action);
            }
        }
    }
}

/// A key already in state is never refused: re-listing the current legacy guardians beside one
/// new ML-DSA-65 key passes (a new legacy key beside them does not), re-naming the current pause
/// key passes, a custody rotation that keeps five legacy signers and adds an ML-DSA-65 sixth
/// passes, and a multisig account that is not custody is not held at all. Signatures by legacy
/// keys in state (the quorum, a validator's unbond, the signers of a pay) are never read.
#[test]
fn keys_already_in_state_keep_their_roles() {
    let p = level3_policy();
    let old: Vec<PublicKey> = (0..6u8).map(|i| pk(SigScheme::Dilithium2, 0x40 + i)).collect();
    let account = [7; 32];
    let state = Held {
        keys: old.iter().map(|k| (Level3Role::Guardian, k.clone())).chain([(Level3Role::PauseKey, old[0].clone())]).collect(),
        custody: Some((account, old.clone())),
        rows: vec![],
    };
    let guardians = |extra: PublicKey| {
        let mut set = old[..5].to_vec();
        set.push(extra);
        tx(Action::RotatePqGuardians { new_pq_guardians: set, nonce: 0, pq_signatures: vec![] })
    };
    assert_eq!(check_new_keys(&p, &guardians(pk(SigScheme::MlDsa65, 1)), LEVEL3, &state), Ok(()));
    assert!(check_new_keys(&p, &guardians(pk(SigScheme::Dilithium2, 1)), LEVEL3, &state).is_err());
    let same_pause = tx(Action::RotatePauseKey { new_pause_key: old[0].clone(), nonce: 0, pq_signatures: vec![] });
    assert_eq!(check_new_keys(&p, &same_pause, LEVEL3, &state), Ok(()));

    let rotate = |extra: PublicKey, account: [u8; 32]| {
        let mut set = old[..5].to_vec();
        set.push(extra);
        tx(Action::MultisigRotate { account, nonce: 0, signers: set, threshold: 5, signatures: vec![] })
    };
    assert_eq!(check_new_keys(&p, &rotate(pk(SigScheme::MlDsa65, 2), account), LEVEL3, &state), Ok(()), "5 of 6, one new ML-DSA-65");
    assert_eq!(
        check_new_keys(&p, &rotate(pk(SigScheme::Dilithium2, 2), account), LEVEL3, &state),
        Err(PqPolicyError::BelowLevel3 { role: Level3Role::CustodySigner, scheme: SigScheme::Dilithium2, height: LEVEL3 })
    );
    assert_eq!(check_new_keys(&p, &rotate(pk(SigScheme::Dilithium2, 2), [8; 32]), LEVEL3, &state), Ok(()), "not a custody account");

    let legacy = key(SigScheme::Dilithium2, 0x40);
    let signed = legacy.sign(b"m");
    for t in [
        tx(Action::Unbond { validator: legacy.address(), amount: 1, nonce: 0, signature: signed.clone() }),
        tx(Action::PauseMints { nonce: 0, signature: signed.clone() }),
        tx(Action::UnpauseMints { nonce: 0, pq_signatures: vec![PqSignature { index: 0, signature: signed.as_bytes().to_vec() }] }),
        tx(Action::MultisigPay { account, nonce: 0, time: 0, pays: vec![], signatures: vec![SignerSignature { index: 0, signature: signed.clone() }] }),
    ] {
        assert_eq!(check_new_keys(&p, &t, u64::MAX, &state), Ok(()), "{:?}", t.action);
    }
}

/// The report lists exactly the keys below level 3, with their holders.
#[test]
fn the_legacy_report_lists_keys_below_level3() {
    let p = level3_policy();
    let roles = vec![
        (Level3Role::Validator, "v".to_string(), pk(SigScheme::Dilithium2, 1)),
        (Level3Role::Guardian, "guardian 0".to_string(), pk(SigScheme::MlDsa44, 2)),
        (Level3Role::Guardian, "guardian 1".to_string(), pk(SigScheme::MlDsa65, 3)),
        (Level3Role::PauseKey, "pause key".to_string(), pk(SigScheme::MlDsa87, 4)),
    ];
    let r = LegacyKeyReport::new(&p, LEVEL3, &[[1; 32]], roles);
    assert_eq!((r.level3_height, r.level3_active, r.agility_height), (Some(LEVEL3), true, Some(ACTIVATION)));
    assert_eq!(r.custody_accounts, vec![hex::encode([1u8; 32])]);
    let listed: Vec<(Level3Role, &str, &str)> = r.keys.iter().map(|k| (k.role, k.holder.as_str(), k.scheme.as_str())).collect();
    assert_eq!(listed, vec![(Level3Role::Validator, "v", "dilithium2"), (Level3Role::Guardian, "guardian 0", "ml-dsa-44")]);
}

/// The custody table: chain 22's row names its genesis, every id is 32 bytes of hex, and an
/// unlisted genesis has none.
#[test]
fn the_custody_table_is_keyed_by_genesis_hash() {
    for (chain, genesis, ids) in CUSTODY_ACCOUNTS {
        assert_eq!(genesis.len(), 64, "chain {chain}");
        assert_eq!(custody_accounts(genesis).len(), ids.len());
    }
    assert!(custody_accounts(&"00".repeat(32)).is_empty());
}

/// Review of #214: a top-up `Bond` (no registration) of a register row brings the row's key back
/// into the validator role. With the row bonded the key is active and passes; with the row at
/// stake 0 (fully unbonded) it is a key entering the role, so a legacy one is refused from the
/// level-3 height — a re-bond after the height with a legacy key is a new key. A row the state
/// does not have is the staking rules' to refuse (`RegistrationRequired`), not this one's.
#[test]
fn a_top_up_of_an_unbonded_legacy_row_is_a_new_key() {
    let p = level3_policy();
    let legacy = pk(SigScheme::Dilithium2, 0x51);
    let top_up = tx(Action::Bond { validator: legacy.address(), amount: 1, registration: None });
    let vested = tx(Action::BondVested {
        entry: [0; 32],
        validator: legacy.address(),
        amount: 1,
        registration: None,
        nonce: 0,
        signature: Signature::empty(),
    });
    let bonded = Held { keys: vec![(Level3Role::Validator, legacy.clone())], rows: vec![legacy.clone()], ..Held::default() };
    let unbonded = Held { rows: vec![legacy.clone()], ..Held::default() };
    for t in [&top_up, &vested] {
        assert_eq!(check_new_keys(&p, t, LEVEL3, &bonded), Ok(()), "bonded: active");
        assert_eq!(
            check_new_keys(&p, t, LEVEL3, &unbonded),
            Err(PqPolicyError::BelowLevel3 { role: Level3Role::Validator, scheme: SigScheme::Dilithium2, height: LEVEL3 })
        );
        assert_eq!(check_new_keys(&p, t, LEVEL3 - 1, &unbonded), Ok(()), "below the height");
        assert_eq!(check_new_keys(&p, t, LEVEL3, &Held::default()), Ok(()), "no row: not this rule's");
    }
    let ml = pk(SigScheme::MlDsa65, 0x52);
    let unbonded_ml = Held { rows: vec![ml.clone()], ..Held::default() };
    assert_eq!(check_new_keys(&p, &tx(Action::Bond { validator: ml.address(), amount: 1, registration: None }), LEVEL3, &unbonded_ml), Ok(()));
}

/// The report lists the keys of pending rotations after the active ones, marked `pending`, and
/// only those below level 3.
#[test]
fn the_legacy_report_marks_pending_keys() {
    let r = LegacyKeyReport::new(&level3_policy(), LEVEL3, &[], vec![(Level3Role::PauseKey, "pause key".to_string(), pk(SigScheme::Dilithium2, 1))])
        .with_pending(vec![
            (Level3Role::Guardian, "pending guardian 0".to_string(), pk(SigScheme::Dilithium2, 2)),
            (Level3Role::Guardian, "pending guardian 1".to_string(), pk(SigScheme::MlDsa65, 3)),
            (Level3Role::PauseKey, "pending pause key".to_string(), pk(SigScheme::MlDsa44, 4)),
        ]);
    let listed: Vec<(&str, bool, &str)> = r.keys.iter().map(|k| (k.holder.as_str(), k.pending, k.pending_marker())).collect();
    assert_eq!(
        listed,
        vec![("pause key", false, ""), ("pending guardian 0", true, " (pending)"), ("pending pause key", true, " (pending)")]
    );
    // A report from a build before the field reads as all-active.
    let old: LegacyKey = serde_json::from_str(r#"{"role":"Guardian","holder":"guardian 0","scheme":"dilithium2"}"#).unwrap();
    assert!(!old.pending);
}

/// The compile-time order check over the activation tables: a set later row needs a set earlier
/// row for the same genesis, at or below it; an unset later row is always fine.
#[test]
fn activation_tables_are_checked_in_order() {
    const A: &str = "aa";
    const B: &str = "bb";
    assert!(ordered(&[(1, A, Some(10))], &[(1, A, Some(10)), (2, B, None)]));
    assert!(ordered(&[(1, A, Some(10))], &[(1, A, Some(11))]));
    assert!(!ordered(&[(1, A, Some(10))], &[(1, A, Some(9))]), "below the earlier height");
    assert!(!ordered(&[(1, A, None)], &[(1, A, Some(9))]), "earlier unset");
    assert!(!ordered(&[(1, A, Some(1))], &[(2, B, Some(9))]), "no earlier row");
    assert!(ordered(&PQ_AGILITY_ACTIVATIONS, &PQ_LEVEL3_ACTIVATIONS));
    assert!(ordered(&PQ_LEVEL3_ACTIVATIONS, &PQ_CUSTODY_HYBRID_ACTIVATIONS));
}

// ── the custody hybrid (issue #216) ───────────────────────────────────────────────────────────

const HYBRID: SigScheme = SigScheme::HybridMlDsa65SlhDsa128s;
const HYBRID_H: u64 = 300;

fn hybrid_policy() -> PqPolicy {
    level3_policy().with_hybrid(Some(HYBRID_H))
}

/// The hybrid is refused everywhere while unscheduled, and from activation is allowed for the
/// custody roles (guardian, pause key, multisig signer) only — never validators, peer bindings,
/// aggregators, accounts or msauth signers. A validator's hybrid signature is refused by the walk
/// even past every height.
#[test]
fn the_hybrid_is_for_custody_roles_only() {
    assert_eq!(CHAIN_22_PQ_CUSTODY_HYBRID_HEIGHT, None, "nothing activates by itself");
    assert_eq!(PqPolicy::for_genesis(CHAIN_22_GENESIS).hybrid(), None, "chain 22's row is unscheduled");
    assert_eq!(pq_custody_hybrid_activation(&"00".repeat(32)), None, "no row: unscheduled");
    assert_eq!(PqPolicy::unscheduled().hybrid(), None);
    let unscheduled = PqPolicy::with_activation(None);
    let p = PqPolicy::with_activation(Some(ACTIVATION));
    for role in KeyRole::ALL {
        for h in [0, ACTIVATION, u64::MAX] {
            assert!(!unscheduled.allowed(role, HYBRID, h));
        }
        assert!(!p.allowed(role, HYBRID, ACTIVATION - 1));
        let custody = matches!(role, KeyRole::Guardian | KeyRole::PauseKey | KeyRole::MultisigSigner);
        assert_eq!(p.allowed(role, HYBRID, ACTIVATION), custody, "{role:?}");
    }
    let k = key(HYBRID, 1);
    let sig = k.sign(b"m");
    let unbond = tx(Action::Unbond { validator: k.address(), amount: 1, nonce: 0, signature: sig.clone() });
    assert!(matches!(
        check_transaction(&hybrid_policy(), &unbond, u64::MAX),
        Err(PqPolicyError::NotAllowed { role: KeyRole::Validator, scheme: HYBRID, .. })
    ));
    let pause = tx(Action::PauseMints { nonce: 0, signature: sig.clone() });
    assert_eq!(check_transaction(&p, &pause, ACTIVATION), Ok(()));
    assert!(check_transaction(&p, &pause, ACTIVATION - 1).is_err());
    let quorum = tx(Action::UnpauseMints { nonce: 0, pq_signatures: vec![PqSignature { index: 0, signature: sig.as_bytes().to_vec() }] });
    assert_eq!(check_transaction(&p, &quorum, ACTIVATION), Ok(()));
    let pay = tx(Action::MultisigPay { account: [0; 32], nonce: 0, time: 0, pays: vec![], signatures: vec![SignerSignature { index: 0, signature: sig }] });
    assert_eq!(check_transaction(&p, &pay, ACTIVATION), Ok(()));
}

/// From the custody-hybrid height (inclusive) a key entering the guardian, pause-key or
/// custody-signer role must be the hybrid: an ML-DSA-65 or -87 key is refused there as
/// `NotHybrid`, a legacy one still as `BelowLevel3`; a validator stays at level 3 (ML-DSA-65 is
/// fine, the hybrid is not its scheme at all). The block before the height takes ML-DSA-65.
#[test]
fn from_the_hybrid_height_new_custody_keys_must_be_hybrid() {
    let p = hybrid_policy();
    assert!(!p.hybrid_active(HYBRID_H - 1) && p.hybrid_active(HYBRID_H));
    assert!(!level3_policy().hybrid_active(u64::MAX), "no hybrid height, no hybrid rule");
    assert!(!PqPolicy::with_activation(Some(ACTIVATION)).with_hybrid(Some(0)).hybrid_active(u64::MAX), "needs level 3");
    let custody_id = crate::ledger::multisig::account_id(1, &[5; 32], 5, &[]);
    let hybrid = pk(HYBRID, 9);
    let ml65 = pk(SigScheme::MlDsa65, 9);
    let cases = |k: &PublicKey| {
        vec![
            (Level3Role::Guardian, tx(Action::RotatePqGuardiansV2 { new_pq_guardians: vec![k.clone()], possession: vec![], nonce: 0, pq_signatures: vec![] })),
            (Level3Role::PauseKey, tx(Action::RotatePauseKeyV2 { new_pause_key: k.clone(), possession: vec![], nonce: 0, pq_signatures: vec![] })),
            (
                Level3Role::CustodySigner,
                tx(Action::MultisigRotate { account: custody_id, nonce: 0, signers: vec![k.clone()], threshold: 1, signatures: vec![] }),
            ),
        ]
    };
    let state = Held { keys: vec![], custody: Some((custody_id, vec![])), rows: vec![] };
    for (role, t) in cases(&ml65) {
        assert_eq!(check_new_keys(&p, &t, HYBRID_H - 1, &state), Ok(()), "{role:?} below the height");
        assert_eq!(check_new_keys(&p, &t, HYBRID_H, &state), Err(PqPolicyError::NotHybrid { role, scheme: SigScheme::MlDsa65, height: HYBRID_H }));
    }
    for (role, t) in cases(&pk(SigScheme::Dilithium2, 9)) {
        assert_eq!(check_new_keys(&p, &t, HYBRID_H, &state), Err(PqPolicyError::BelowLevel3 { role, scheme: SigScheme::Dilithium2, height: HYBRID_H }));
    }
    for (role, t) in cases(&hybrid) {
        assert_eq!(check_new_keys(&p, &t, HYBRID_H, &state), Ok(()), "{role:?}");
    }
    let admit = tx(Action::AdmitValidator { candidate: ml65.clone(), signatures: vec![] });
    assert_eq!(check_new_keys(&p, &admit, u64::MAX, &state), Ok(()), "validators are level 3, not hybrid");
    // A key in state keeps its role: a 5-of-6 custody rotation keeping five ML-DSA-65 signers and
    // adding a hybrid sixth passes; adding a sixth ML-DSA-65 key does not.
    let old: Vec<PublicKey> = (0..6u8).map(|i| pk(SigScheme::MlDsa65, 0x50 + i)).collect();
    let held = Held { keys: vec![], custody: Some((custody_id, old.clone())), rows: vec![] };
    let rotate = |extra: PublicKey| {
        let mut set = old[..5].to_vec();
        set.push(extra);
        tx(Action::MultisigRotate { account: custody_id, nonce: 0, signers: set, threshold: 5, signatures: vec![] })
    };
    assert_eq!(check_new_keys(&p, &rotate(hybrid.clone()), HYBRID_H, &held), Ok(()));
    assert!(matches!(check_new_keys(&p, &rotate(pk(SigScheme::MlDsa87, 1)), HYBRID_H, &held), Err(PqPolicyError::NotHybrid { .. })));
}

/// The report: once the custody-hybrid height is scheduled, every guardian, pause and custody key
/// that is not the hybrid is listed as needing it; a validator's ML-DSA-65 key is not listed; and
/// a legacy key in a custody role needs the hybrid too. Without the height nothing changes.
#[test]
fn the_report_lists_non_hybrid_custody_keys_once_the_hybrid_height_is_scheduled() {
    let roles = || {
        vec![
            (Level3Role::Validator, "v".to_string(), pk(SigScheme::MlDsa65, 1)),
            (Level3Role::Validator, "w".to_string(), pk(SigScheme::Dilithium2, 2)),
            (Level3Role::Guardian, "guardian 0".to_string(), pk(SigScheme::MlDsa65, 3)),
            (Level3Role::Guardian, "guardian 1".to_string(), pk(HYBRID, 4)),
            (Level3Role::PauseKey, "pause key".to_string(), pk(SigScheme::Dilithium2, 5)),
            (Level3Role::CustodySigner, "acct signer 0".to_string(), pk(SigScheme::MlDsa87, 6)),
        ]
    };
    let r = LegacyKeyReport::new(&hybrid_policy(), HYBRID_H, &[], roles());
    assert_eq!((r.hybrid_height, r.hybrid_active), (Some(HYBRID_H), true));
    let listed: Vec<(&str, &str, &str)> = r.keys.iter().map(|k| (k.holder.as_str(), k.scheme.as_str(), k.needs.as_str())).collect();
    assert_eq!(
        listed,
        vec![
            ("w", "dilithium2", "level3"),
            ("guardian 0", "ml-dsa-65", "hybrid"),
            ("pause key", "dilithium2", "hybrid"),
            ("acct signer 0", "ml-dsa-87", "hybrid"),
        ]
    );
    let before = LegacyKeyReport::new(&hybrid_policy(), HYBRID_H - 1, &[], roles());
    assert_eq!((before.keys.len(), before.hybrid_active), (4, false), "listed before the height too");
    let level3_only = LegacyKeyReport::new(&level3_policy(), HYBRID_H, &[], roles());
    let listed: Vec<&str> = level3_only.keys.iter().map(|k| k.holder.as_str()).collect();
    assert_eq!(listed, vec!["w", "pause key"]);
    assert!(level3_only.keys.iter().all(|k| k.needs == "level3"));
}

/// Issue #217: the KEM activation is its own height. Unset, only ML-KEM-768 is allowed at every
/// height; set, the ML-KEM-1024 schemes from it on; the signature activation does not move it.
#[test]
fn the_kem_schemes_are_allowed_only_from_the_kem_height() {
    use crate::kem::KemScheme;
    assert_eq!(CHAIN_22_PQ_KEM_HEIGHT, None, "nothing activates by itself");
    assert_eq!(PqPolicy::unscheduled().kem_activation(), None);
    for h in [0, 1, 900_000, u64::MAX] {
        assert!(PqPolicy::unscheduled().kem_allowed(KemScheme::MlKem768, h));
        assert!(!PqPolicy::unscheduled().kem_allowed(KemScheme::MlKem1024, h));
        assert!(!PqPolicy::unscheduled().kem_allowed(KemScheme::XWingMlKem1024, h));
        assert!(!PqPolicy::with_activation(Some(0)).kem_active(h), "the signature height is not the KEM height");
    }
    let p = PqPolicy::unscheduled().with_kem_activation(Some(100));
    assert_eq!(p.activation(), PqPolicy::unscheduled().activation());
    for s in KemScheme::ALL {
        assert_eq!(p.kem_allowed(s, 99), !s.is_tagged());
        assert!(p.kem_allowed(s, 100));
        assert!(p.kem_allowed(s, 101));
    }
}
