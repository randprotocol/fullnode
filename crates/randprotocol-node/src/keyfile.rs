//! On-disk key file: only the 32-byte seed is secret; the rest is derived.
//!
//! Issue #214: the file records its signature scheme. A Dilithium2 key (the default, and every
//! key written before) has no `scheme` field, so its file is byte for byte what it always was and
//! older tools read it; any other scheme writes `"scheme": "ml-dsa-65"` (`SigScheme`'s name) and
//! the key is the seed under that scheme. A tool older than the field would ignore it and derive
//! the seed's Dilithium2 key — a different key and address — so a tagged file's `public_key` is
//! checked against what the seed derives when it is read.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use randprotocol_core::crypto::SigScheme;
use randprotocol_core::Keypair;
use std::path::Path;

#[derive(Serialize, Deserialize)]
pub struct KeyFile {
    pub seed: String,
    pub address: String,
    pub public_key: String,
    /// The key's scheme; absent for Dilithium2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
}

impl KeyFile {
    pub fn from_keypair(kp: &Keypair) -> KeyFile {
        KeyFile {
            seed: hex::encode(kp.seed()),
            address: kp.address().to_base58(),
            public_key: kp.public_key().to_hex(),
            scheme: (!kp.scheme().is_legacy()).then(|| kp.scheme().to_string()),
        }
    }

    /// The file's scheme: Dilithium2 when absent.
    pub fn scheme(&self) -> Result<SigScheme> {
        match &self.scheme {
            None => Ok(SigScheme::Dilithium2),
            Some(name) => name.parse().map_err(|_| {
                anyhow::anyhow!("unknown key scheme {name:?} (one of {})", SigScheme::ALL.map(|s| s.to_string()).join(", "))
            }),
        }
    }

    /// Write a new key file, refusing to touch an existing path (VK-7, audit v6). This is what
    /// `rand-node keygen` writes: a validator's key, a token authority's, a vesting beneficiary's,
    /// the pause key. Nothing keeps a second copy of the seed, and the key signs its own `Unbond`,
    /// `Withdraw` and `ClaimVested`, so truncating one — a second `keygen` to the same `--out`, a
    /// shell history replayed — loses what it controls for good. There is deliberately no
    /// overwriting sibling and no `--force`: no caller in this tree replaces a key, and an operator
    /// who means to moves the old file aside first.
    pub fn write_new(&self, path: &Path) -> Result<()> {
        let s = serde_json::to_string_pretty(self)?;
        let refused = || format!("{} already exists or cannot be created; refusing to overwrite a key file (move the old one aside first)", path.display());
        // `create_new` closes the exists-then-write race, and the mode is part of the `open`:
        // writing first and chmodding afterwards leaves the seed world-readable for a window.
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).with_context(refused)?;
            f.write_all(s.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
            // On disk before the address is printed: a power loss right after must not leave an
            // empty file where the only copy of the seed should be.
            f.sync_all().with_context(|| format!("flushing {}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path).with_context(refused)?;
            f.write_all(s.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
            f.sync_all().with_context(|| format!("flushing {}", path.display()))?;
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<KeyFile> {
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(serde_json::from_str(&s)?)
    }

    pub fn seed_bytes(&self) -> Result<[u8; 32]> {
        let v = hex::decode(&self.seed)?;
        v.try_into().map_err(|_| anyhow::anyhow!("seed must be 32 bytes"))
    }

    /// The key: the seed under the file's scheme. A file naming a scheme must also carry the
    /// public key that seed derives under it (a mixed-up or hand-edited file is refused here,
    /// before anything is signed).
    pub fn keypair(&self) -> Result<Keypair> {
        let scheme = self.scheme()?;
        let kp = Keypair::from_seed_with(scheme, self.seed_bytes()?)?;
        if self.scheme.is_some() && !self.public_key.trim().eq_ignore_ascii_case(&kp.public_key().to_hex()) {
            anyhow::bail!("the key file's public_key is not the {scheme} key its seed derives");
        }
        Ok(kp)
    }
}

pub fn load_keypair(path: &Path) -> Result<Keypair> {
    KeyFile::read(path)?.keypair()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VK-7 (audit v6): `rand-node keygen` truncated whatever was at `--out`. The file is a
    /// validator's, a token authority's, a vesting beneficiary's or the pause key — the only copy
    /// of its seed — so a second write to the same path must fail and leave the first key's bytes
    /// exactly as they were.
    #[test]
    fn a_second_key_written_to_the_same_path_is_refused_and_the_first_survives() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key.json");
        let first = Keypair::generate();
        KeyFile::from_keypair(&first).write_new(&path).unwrap();
        let before = std::fs::read(&path).unwrap();

        let second = KeyFile::from_keypair(&Keypair::generate()).write_new(&path);
        assert!(second.is_err(), "a second key was written over the first");
        let why = format!("{:#}", second.unwrap_err());
        assert!(why.contains("refusing to overwrite"), "{why}");
        assert!(std::fs::read(&path).unwrap() == before, "the first key file changed");
        assert_eq!(load_keypair(&path).unwrap().address(), first.address());
    }

    /// Issue #214: a Dilithium2 file has exactly the three fields it always had (no `scheme`), and
    /// a file written by an older build reads back as Dilithium2. An ML-DSA file names its scheme
    /// and reads back as that key; a file whose `public_key` is not what its seed derives under
    /// the named scheme, or naming an unknown scheme, is refused.
    #[test]
    fn a_key_file_records_its_scheme_and_a_legacy_file_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = Keypair::from_seed([3; 32]).unwrap();
        let json = serde_json::to_value(KeyFile::from_keypair(&legacy)).unwrap();
        assert_eq!(json.as_object().unwrap().keys().collect::<Vec<_>>(), ["address", "public_key", "seed"]);
        let old = dir.path().join("old.key.json");
        std::fs::write(&old, format!(r#"{{"seed":"{}","address":"x","public_key":"y"}}"#, hex::encode([3u8; 32]))).unwrap();
        assert_eq!(load_keypair(&old).unwrap().public_key(), legacy.public_key(), "an older file is Dilithium2");
        for scheme in [SigScheme::MlDsa44, SigScheme::MlDsa65, SigScheme::MlDsa87, SigScheme::HybridMlDsa65SlhDsa128s] {
            let kp = Keypair::from_seed_with(scheme, [3; 32]).unwrap();
            let path = dir.path().join(format!("{scheme}.key.json"));
            KeyFile::from_keypair(&kp).write_new(&path).unwrap();
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(v["scheme"], scheme.to_string());
            let back = load_keypair(&path).unwrap();
            assert_eq!((back.scheme(), back.public_key()), (scheme, kp.public_key()));
        }
        let mut wrong = KeyFile::from_keypair(&Keypair::from_seed_with(SigScheme::MlDsa65, [3; 32]).unwrap());
        wrong.public_key = Keypair::from_seed_with(SigScheme::MlDsa65, [4; 32]).unwrap().public_key().to_hex();
        assert!(wrong.keypair().unwrap_err().to_string().contains("not the ml-dsa-65 key its seed derives"));
        wrong.scheme = Some("rsa".into());
        assert!(wrong.keypair().unwrap_err().to_string().contains("unknown key scheme"));
    }

    /// The file is owner-only from the moment it exists (the mode is part of the `open`, not a
    /// `chmod` after the seed is already on disk).
    #[cfg(unix)]
    #[test]
    fn a_new_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key.json");
        KeyFile::from_keypair(&Keypair::generate()).write_new(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
