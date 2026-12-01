use randprotocol_core::fingerprint::Fingerprint;
use randprotocol_core::notes::ShieldedAddress;
use randprotocol_core::payment_uri::PaymentUri;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/address-sharing.json")).unwrap()
}

fn seed_address() -> String {
    vectors()["fingerprints"][0]["address"].as_str().unwrap().to_string()
}

#[test]
fn fingerprints_match_the_vectors() {
    for v in vectors()["fingerprints"].as_array().unwrap() {
        let a = ShieldedAddress::parse(v["address"].as_str().unwrap()).unwrap();
        assert_eq!(a.fingerprint().to_string(), v["fingerprint"].as_str().unwrap());
    }
}

#[test]
fn fingerprint_parse_is_lenient() {
    let f = Fingerprint::parse("1WCV-YC8F-47BY-5RZY").unwrap();
    assert_eq!(Fingerprint::parse("1wcvyc8f47by5rzy"), Some(f));
    assert_eq!(Fingerprint::parse("IWCV-YC8F-47BY-5RZY"), Some(f), "I reads as 1");
    assert_eq!(Fingerprint::parse("1WCV-YC8F-47BY-5RZ"), None, "15 digits");
    assert_eq!(Fingerprint::parse("1WCV-YC8F-47BY-5RZU"), None, "U is not a digit");
}

#[test]
fn uris_match_the_vectors() {
    let a = seed_address();
    for v in vectors()["uris"].as_array().unwrap() {
        let uri = v["uri"].as_str().unwrap().replace("<A>", &a);
        match PaymentUri::parse(&uri) {
            Ok(p) => {
                assert!(v["ok"].as_bool().unwrap_or(false), "{uri} should be refused");
                assert_eq!(p.amount.as_deref(), v["amount"].as_str());
                assert_eq!(p.asset.as_deref(), v["asset"].as_str());
                assert_eq!(p.memo.as_deref(), v["memo"].as_str());
                let canonical = v.get("canonical").and_then(|c| c.as_str()).map(|c| c.replace("<A>", &a)).unwrap_or(uri.clone());
                assert_eq!(p.format(), canonical, "round trip");
            }
            Err(e) => {
                let want = v["err"].as_str().unwrap_or_else(|| panic!("{uri} refused: {e:?}"));
                assert!(format!("{e:?}").starts_with(want), "{uri}: {e:?} is not {want}");
            }
        }
    }
}

/// Issue #217: one address per KEM scheme — `rand1` ML-KEM-768 (the default, byte for byte as
/// before), `rand2` ML-KEM-1024, `rand3` X25519 + ML-KEM-1024 — and a prefix that disagrees with
/// the key is refused. (`randprotocol-zkvm`'s `pq_kem` tests derive these from spend key `[7; 8]`.)
#[test]
fn kem_addresses_carry_their_schemes_prefix() {
    use randprotocol_core::kem::KemScheme;
    use randprotocol_core::notes::AddressError;
    let rows = vectors()["kem_addresses"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 3);
    let parsed: Vec<ShieldedAddress> = rows
        .iter()
        .zip(KemScheme::ALL)
        .map(|(v, s)| {
            let text = v["address"].as_str().unwrap();
            assert_eq!(v["prefix"].as_str().unwrap(), s.address_prefix());
            assert!(text.starts_with(s.address_prefix()));
            let a = ShieldedAddress::parse_any(text).unwrap();
            assert_eq!(a.kem_scheme(), Some(s));
            assert_eq!(a.to_string(), text, "round trip");
            assert_eq!(a.fingerprint().to_string(), v["fingerprint"].as_str().unwrap());
            assert_eq!(ShieldedAddress::parse(text).is_ok(), s == KemScheme::MlKem768, "parse is rand1-only");
            // A payment link carries any of them.
            let uri = format!("randpay:{text}?amount=1");
            assert_eq!(PaymentUri::parse(&uri).unwrap().address, a);
            a
        })
        .collect();
    // Every pair of (prefix, key) that disagrees is refused by name.
    for (named, _) in KemScheme::ALL.iter().zip(&parsed) {
        for (key, a) in KemScheme::ALL.iter().zip(&parsed) {
            if named == key {
                continue;
            }
            let text = a.to_string().replacen(key.address_prefix(), named.address_prefix(), 1);
            assert_eq!(ShieldedAddress::parse_any(&text), Err(AddressError::PrefixMismatch { named: *named, key: *key }));
            assert!(PaymentUri::parse(&format!("randpay:{text}")).is_err());
        }
    }
}
