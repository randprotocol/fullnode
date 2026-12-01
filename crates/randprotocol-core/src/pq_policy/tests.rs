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
        assert_eq!(PqPolicy::for_genesis(hash), PqPolicy::with_activation(height));
    }
    assert_eq!(PQ_AGILITY_ACTIVATIONS[0], (22, CHAIN_22_GENESIS, CHAIN_22_PQ_AGILITY_HEIGHT));
    assert_eq!(pq_agility_activation(CHAIN_22_GENESIS), None);
    let other = "00".repeat(32);
    assert_eq!(pq_agility_activation(&other), None);
    assert_eq!(PqPolicy::for_genesis(&other), PqPolicy::unscheduled());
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
