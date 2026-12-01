//! `randpay:` links as QR codes: level M, byte mode (spec §2.2).
//!
//! Memo budget beside the longest address and `amount=1` (version 40, 2 331 bytes; measured in
//! the tests below): `rand1` — 510 bytes of unreserved ASCII (the whole memo cap) or 214
//! percent-encoded bytes; `rand2` (ML-KEM-1024) — 116 / 38; `rand3` (hybrid) — 66 / 22. A link
//! that does not fit is refused with [`TOO_LONG`], whatever the address.

use anyhow::Result;
use qrcode::{EcLevel, QrCode};

/// What every wallet says when a link will not fit any QR code (web, iOS, Android, the website).
pub const TOO_LONG: &str = "This link is too long for a QR code; share or copy it instead.";

/// `text` at level M, or [`TOO_LONG`] when it does not fit version 40 (2 331 bytes).
fn encode(text: &str) -> Result<QrCode> {
    QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).map_err(|e| match e {
        qrcode::types::QrError::DataTooLong => anyhow::anyhow!(TOO_LONG),
        other => anyhow::anyhow!("{other}"),
    })
}

pub fn terminal(text: &str) -> Result<String> {
    let code = encode(text)?;
    Ok(code.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build())
}

pub fn png(text: &str, path: &std::path::Path) -> Result<()> {
    let code = encode(text)?;
    code.render::<image::Luma<u8>>().min_dimensions(600, 600).build().save(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use randprotocol_core::notes::ShieldedAddress;
    use randprotocol_core::payment_uri::PaymentUri;

    /// A real address from the shared vectors: 1 666 characters, the longest a `rand1…` address
    /// can be (`rand1` plus base58 of 32 + 1 184 bytes, at most 1 661 characters).
    fn longest_address() -> ShieldedAddress {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../randprotocol-core/tests/vectors/address-sharing.json")).unwrap();
        let a = ShieldedAddress::parse(v["fingerprints"][0]["address"].as_str().unwrap()).unwrap();
        assert_eq!(a.to_string().len(), 1666);
        a
    }

    fn link(memo: String) -> String {
        PaymentUri { address: longest_address(), amount: Some("1".into()), asset: None, memo: Some(memo) }.format()
    }

    /// Which memos fit a level-M QR code (version 40: 2 331 bytes) beside the longest address and
    /// `amount=1`, measured: a memo of unreserved ASCII (letters, digits, `-._~`) fits at the full
    /// 510 bytes; every other byte is percent-encoded to three characters, so a memo that is all
    /// such bytes (spaces, punctuation, any non-ASCII text) fits only up to 214 bytes — a 510-byte
    /// memo of `é` does not. What does not fit is refused with the same sentence every wallet
    /// shows, never a QR of some other text.
    #[test]
    fn which_memos_fit_at_level_m_beside_the_longest_address() {
        terminal(&link("x".repeat(510))).expect("510 bytes of unreserved ASCII fit");
        terminal(&link(" ".repeat(214))).expect("214 percent-encoded bytes fit");
        for too_long in [" ".repeat(215), "é".repeat(255)] {
            let e = terminal(&link(too_long)).expect_err("does not fit").to_string();
            assert_eq!(e, TOO_LONG);
        }
    }

    /// Issue #217: the longest `rand2` (ML-KEM-1024, 2 192 characters) and `rand3` (hybrid,
    /// 2 236 characters) addresses, from the shared vectors (base58 of 32 + 1 569 / 32 + 1 601
    /// bytes is at most 2 187 / 2 231 characters after the prefix).
    fn kem_address(prefix: &str) -> ShieldedAddress {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../randprotocol-core/tests/vectors/address-sharing.json")).unwrap();
        let row = v["kem_addresses"].as_array().unwrap().iter().find(|r| r["prefix"] == prefix).unwrap();
        ShieldedAddress::parse_any(row["address"].as_str().unwrap()).unwrap()
    }

    /// Issue #217: the memo budget at level M (version 40) beside a `rand2` / `rand3` address and
    /// `amount=1`, measured with this encoder. The bare link fits, and so does a short memo:
    ///
    /// | address | unreserved ASCII memo | percent-encoded memo (spaces, punctuation, non-ASCII) |
    /// |---|---|---|
    /// | `rand1` (1 666 chars) | 510 bytes (the memo cap) | 214 bytes |
    /// | `rand2` (2 192 chars) | 116 bytes | 38 bytes (19 `é`) |
    /// | `rand3` (2 236 chars) | 66 bytes | 22 bytes (11 `é`) |
    ///
    /// Anything longer is refused with the same [`TOO_LONG`] sentence as a `rand1` link — the
    /// link itself is still the way to share it.
    #[test]
    fn which_memos_fit_at_level_m_beside_the_longest_rand2_and_rand3_addresses() {
        for (prefix, ascii, encoded) in [("rand2", 116, 38), ("rand3", 66, 22)] {
            let a = kem_address(prefix);
            assert_eq!(a.to_string().len(), if prefix == "rand2" { 2192 } else { 2236 });
            let link = |memo: Option<String>| PaymentUri { address: a.clone(), amount: Some("1".into()), asset: None, memo }.format();
            terminal(&link(None)).expect("the bare link fits");
            terminal(&link(Some("x".repeat(ascii)))).expect("unreserved ASCII up to the budget");
            terminal(&link(Some(" ".repeat(encoded)))).expect("percent-encoded bytes up to the budget");
            terminal(&link(Some("é".repeat(encoded / 2)))).expect("two-byte characters up to the budget");
            for too_long in ["x".repeat(ascii + 1), " ".repeat(encoded + 1), "é".repeat(encoded / 2 + 1), "x".repeat(510)] {
                assert_eq!(terminal(&link(Some(too_long))).expect_err("does not fit").to_string(), TOO_LONG, "{prefix}");
            }
        }
    }
}
