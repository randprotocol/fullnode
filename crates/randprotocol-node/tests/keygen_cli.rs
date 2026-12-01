//! `rand-node keygen` as an operator runs it: the built binary, a real `--out` (VK-7, audit v6).

use std::process::Command;

fn keygen(out: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rand-node")).arg("keygen").arg("--out").arg(out).output().expect("rand-node runs")
}

/// A second `keygen` to the same `--out` used to truncate the first key — a validator's, an
/// authority's, a vesting beneficiary's — with nothing said. It now fails, says why, and leaves
/// the file byte for byte as it was.
#[test]
fn a_second_keygen_to_the_same_path_fails_and_leaves_the_first_key_intact() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("node.key.json");
    let first = keygen(&out);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let before = std::fs::read(&out).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let second = keygen(&out);
    assert!(!second.status.success(), "a second keygen to the same path succeeded");
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(err.contains("refusing to overwrite"), "{err}");
    assert!(String::from_utf8_lossy(&second.stdout).is_empty(), "no address is printed for a key that was not written");
    assert!(std::fs::read(&out).unwrap() == before, "the first key file changed");
}

fn rand_node(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rand-node")).args(args).output().expect("rand-node runs")
}

/// Issue #214: with no `--scheme` (and with `--scheme dilithium2`) `keygen` prints exactly the
/// two lines it always printed and writes the three fields it always wrote; `address` prints its
/// three lines. A 1 312-byte key: legacy Dilithium2.
#[test]
fn a_default_keygen_is_byte_for_byte_the_legacy_output() {
    let dir = tempfile::tempdir().unwrap();
    for (name, extra) in [("a.key.json", vec![]), ("b.key.json", vec!["--scheme", "dilithium2"])] {
        let out = dir.path().join(name);
        let mut args: Vec<&std::ffi::OsStr> = vec!["keygen".as_ref(), "--out".as_ref(), out.as_os_str()];
        args.extend(extra.iter().map(|s| std::ffi::OsStr::new(*s)));
        let o = rand_node(&args);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let fields: Vec<&String> = file.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["address", "public_key", "seed"], "no scheme field for a legacy key");
        let address = file["address"].as_str().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), format!("wrote {}\naddress: {address}\n", out.display()));
        assert_eq!(file["public_key"].as_str().unwrap().len(), 2 * 1312);
        let a = rand_node(&["address".as_ref(), "--key".as_ref(), out.as_os_str()]);
        let text = String::from_utf8_lossy(&a.stdout);
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.starts_with(&format!("address: {address}\npublic_key: ")));
    }
}

/// `--scheme ml-dsa-65` (and 44, 87, and the custody hybrid of issue #216) writes the scheme into the file and says it on a third line;
/// `address` reads the key back under that scheme (the tagged encoding: one scheme byte, then the
/// raw key) and names it. An unknown scheme is refused before anything is written.
#[test]
fn keygen_with_a_scheme_records_it_and_address_reads_it_back() {
    let dir = tempfile::tempdir().unwrap();
    for (scheme, raw_len) in [("ml-dsa-44", 1312), ("ml-dsa-65", 1952), ("ml-dsa-87", 2592), ("hybrid-ml-dsa-65-slh-dsa-128s", 1952 + 32)] {
        let out = dir.path().join(format!("{scheme}.key.json"));
        let o = rand_node(&["keygen".as_ref(), "--out".as_ref(), out.as_os_str(), "--scheme".as_ref(), scheme.as_ref()]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(file["scheme"], scheme);
        let address = file["address"].as_str().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), format!("wrote {}\naddress: {address}\nscheme: {scheme}\n", out.display()));
        let pk = file["public_key"].as_str().unwrap();
        assert_eq!(pk.len(), 2 * (1 + raw_len));
        let a = rand_node(&["address".as_ref(), "--key".as_ref(), out.as_os_str()]);
        let text = String::from_utf8_lossy(&a.stdout).to_string();
        assert!(text.starts_with(&format!("address: {address}\npublic_key: {pk}\npeer_id: ")), "{text}");
        assert!(text.ends_with(&format!("scheme: {scheme}\n")), "{text}");
    }
    let bad = dir.path().join("bad.key.json");
    let o = rand_node(&["keygen".as_ref(), "--out".as_ref(), bad.as_os_str(), "--scheme".as_ref(), "falcon-512".as_ref()]);
    assert!(!o.status.success());
    assert!(!bad.exists());
}
