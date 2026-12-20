//! Miftah — offline license verification for desktop apps.
//!
//! Behaviour is byte-for-byte identical to `packages/node` (same key format,
//! same status codes, same Arabic messages). `tests/vectors.rs` runs both
//! implementations over `testdata/vectors.json`.
//!
//! Customer builds embed only the public key. Issuing lives on the vendor
//! machine (vendor-app / miftah-keygen), never in a shipped binary.

pub mod clockguard;
pub mod hwid;
pub mod messages;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;

pub const KEY_PREFIX: &str = "MFT1";
pub const DEFAULT_CLOCK_TOLERANCE: i64 = 6 * 3600;
pub const DEFAULT_WARN_DAYS: i64 = 4;        // notice every day for the last 4 days
pub const DEFAULT_GRACE_SECONDS: i64 = 86400; // one day of grace after expiry

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    NoKey,
    Malformed(&'static str),
    Version,
    BadSignature,
    WrongProduct(String),
    Hwid,
    Expired(i64),
    NotYetValid,
    NoPublicKey,
}

impl LicenseError {
    pub fn code(&self) -> &'static str {
        match self {
            LicenseError::NoKey => "ERR_NO_KEY",
            LicenseError::Malformed(_) => "ERR_MALFORMED",
            LicenseError::Version => "ERR_VERSION",
            LicenseError::BadSignature => "ERR_BAD_SIGNATURE",
            LicenseError::WrongProduct(_) => "ERR_WRONG_PRODUCT",
            LicenseError::Hwid => "ERR_HWID",
            LicenseError::Expired(_) => "ERR_EXPIRED",
            LicenseError::NotYetValid => "ERR_NOT_YET",
            LicenseError::NoPublicKey => "ERR_NO_PUBLIC_KEY",
        }
    }

    pub fn message_ar(&self) -> String {
        match self {
            LicenseError::Expired(ts) => {
                let date = crate::format_date(*ts);
                messages::message(self.code(), &[("date", &date)])
            }
            LicenseError::WrongProduct(product) => {
                messages::message(self.code(), &[("product", product)])
            }
            _ => messages::message(self.code(), &[]),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Payload {
    pub v: u32,
    #[serde(default)]
    pub kid: String,
    pub p: String,
    #[serde(default)]
    pub c: String,
    #[serde(default)]
    pub h: String,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub ed: String,
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct License {
    pub payload: Payload,
    pub code: &'static str,
    pub days_left: Option<i64>,
    pub grace_left_seconds: Option<i64>,
}

impl License {
    pub fn message_ar(&self) -> String {
        match self.days_left {
            Some(days) => messages::message(self.code, &[("days", &days.to_string())]),
            None => messages::message(self.code, &[]),
        }
    }

    pub fn client(&self) -> &str { &self.payload.c }
    pub fn product(&self) -> &str { &self.payload.p }
    pub fn edition(&self) -> &str { &self.payload.ed }
    pub fn license_id(&self) -> &str { &self.payload.id }
    pub fn expires_at(&self) -> Option<i64> { if self.payload.exp > 0 { Some(self.payload.exp) } else { None } }
}

pub struct VerifyOptions<'a> {
    pub public_key_pem: &'a str,
    pub product: &'a str,
    pub hwid: &'a str,
    pub now: i64,
    pub clock_tolerance: i64,
    pub warn_days: i64,
    pub grace_seconds: i64,
}

impl<'a> VerifyOptions<'a> {
    pub fn new(public_key_pem: &'a str, product: &'a str, hwid: &'a str, now: i64) -> Self {
        Self {
            public_key_pem,
            product,
            hwid,
            now,
            clock_tolerance: DEFAULT_CLOCK_TOLERANCE,
            warn_days: DEFAULT_WARN_DAYS,
            grace_seconds: DEFAULT_GRACE_SECONDS,
        }
    }
}

pub fn normalize_hwid(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

fn verifying_key_from_pem(pem: &str) -> Result<VerifyingKey, LicenseError> {
    let body: String = pem
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = STANDARD.decode(body.trim()).map_err(|_| LicenseError::NoPublicKey)?;
    // SubjectPublicKeyInfo for Ed25519 is always these 12 bytes + the 32-byte key.
    const PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    if der.len() != 44 || der[..12] != PREFIX {
        return Err(LicenseError::NoPublicKey);
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&der[12..44]);
    VerifyingKey::from_bytes(&bytes).map_err(|_| LicenseError::NoPublicKey)
}

pub fn verify_key(key: &str, options: &VerifyOptions) -> Result<License, LicenseError> {
    if key.trim().is_empty() {
        return Err(LicenseError::NoKey);
    }

    let cleaned: String = key.chars().filter(|c| !c.is_whitespace()).collect();
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() != 3 || !parts[0].eq_ignore_ascii_case(KEY_PREFIX) {
        return Err(LicenseError::Malformed("prefix_or_parts"));
    }

    let payload_bytes = b64url_decode(parts[1]).ok_or(LicenseError::Malformed("payload_base64"))?;
    let signature_bytes = b64url_decode(parts[2]).ok_or(LicenseError::Malformed("signature_base64"))?;
    if signature_bytes.len() != 64 || payload_bytes.is_empty() {
        return Err(LicenseError::Malformed("shape"));
    }

    let verifying_key = verifying_key_from_pem(options.public_key_pem)?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| LicenseError::BadSignature)?;
    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| LicenseError::BadSignature)?;

    let payload: Payload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| LicenseError::Malformed("payload_json"))?;

    if payload.v != 2 {
        return Err(LicenseError::Version);
    }

    if !options.product.is_empty() && payload.p != options.product {
        return Err(LicenseError::WrongProduct(payload.p.clone()));
    }

    let floating = payload.h == "*";
    if !floating && normalize_hwid(&payload.h).is_empty() {
        return Err(LicenseError::Malformed("hwid_missing"));
    }
    if !floating && normalize_hwid(&payload.h) != normalize_hwid(options.hwid) {
        return Err(LicenseError::Hwid);
    }

    if payload.iat > 0 && options.now + options.clock_tolerance < payload.iat {
        return Err(LicenseError::NotYetValid);
    }

    if payload.exp > 0 && options.now > payload.exp + options.grace_seconds {
        return Err(LicenseError::Expired(payload.exp));
    }

    if payload.exp > 0 && options.now > payload.exp {
        // Inside the one-day grace window: the app still opens, with a clear notice.
        let grace_left = payload.exp + options.grace_seconds - options.now;
        return Ok(License {
            payload,
            code: "OK_GRACE",
            days_left: Some(0),
            grace_left_seconds: Some(grace_left),
        });
    }

    let days_left = if payload.exp > 0 {
        Some(((payload.exp - options.now) as f64 / 86400.0).ceil() as i64)
    } else {
        None
    };

    let code = match days_left {
        Some(days) if days <= options.warn_days => "OK_WARN_EXPIRING",
        _ => "OK",
    };

    Ok(License { payload, code, days_left, grace_left_seconds: None })
}

/// yyyy-mm-dd from a unix timestamp (UTC), without a date library.
pub fn format_date(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let (mut year, mut remaining) = (1970i64, days);
    loop {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let length = if leap { 366 } else { 365 };
        if remaining < length { break; }
        remaining -= length;
        year += 1;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let months = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 0usize;
    while remaining >= months[month] {
        remaining -= months[month];
        month += 1;
    }
    format!("{:04}-{:02}-{:02}", year, month + 1, remaining + 1)
}

#[cfg(test)]
mod tests {
    use super::format_date;

    #[test]
    fn formats_dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(1829311979), "2027-12-20");
        assert_eq!(format_date(1797775946), "2026-12-20");
    }
}
