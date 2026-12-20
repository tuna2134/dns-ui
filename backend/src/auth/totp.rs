use chrono::Utc;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use rand::{rngs::SysRng, TryRng};
use sha1::Sha1;
use subtle::ConstantTimeEq;

type HmacSha1 = Hmac<Sha1>;

const TOTP_STEP_SECS: i64 = 30;
const TOTP_DIGITS: u32 = 6;

/// Generates a 160-bit CSPRNG Base32-encoded TOTP secret (RFC 6238 / RFC 4226).
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 20];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG must succeed");
    BASE32_NOPAD.encode(&bytes)
}

/// Builds an `otpauth://totp/...` URI compatible with authenticator apps.
pub fn otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    let enc_issuer = url::form_urlencoded::byte_serialize(issuer.as_bytes()).collect::<String>();
    let enc_account = url::form_urlencoded::byte_serialize(account.as_bytes()).collect::<String>();
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        enc_issuer, enc_account, secret_base32, enc_issuer, TOTP_DIGITS, TOTP_STEP_SECS
    )
}

/// Computes the 6-digit TOTP code for a given Base32 secret and Unix timestamp.
pub fn compute_code(secret_base32: &str, unix_secs: i64) -> anyhow::Result<String> {
    let normalized = secret_base32
        .trim()
        .replace(' ', "")
        .replace('=', "")
        .to_uppercase();
    let secret = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid base32 TOTP secret: {}", e))?;

    let counter = (unix_secs / TOTP_STEP_SECS) as u64;
    let counter_bytes = counter.to_be_bytes();

    let mut mac = HmacSha1::new_from_slice(&secret)?;
    mac.update(&counter_bytes);
    let digest = mac.finalize().into_bytes();

    let offset = (digest[19] & 0x0f) as usize;
    let binary = (((digest[offset] & 0x7f) as u32) << 24)
        | (((digest[offset + 1] & 0xff) as u32) << 16)
        | (((digest[offset + 2] & 0xff) as u32) << 8)
        | ((digest[offset + 3] & 0xff) as u32);

    let code = binary % 10u32.pow(TOTP_DIGITS);
    Ok(format!("{:06}", code))
}

/// Verifies a 6-digit TOTP code with ±1 time-step (±30s) clock skew tolerance in constant time.
/// Returns the matched time step so callers can refuse a step that was already used.
pub fn verify_code(secret_base32: &str, input_code: &str) -> Option<i64> {
    let cleaned = input_code.trim();
    if cleaned.len() != TOTP_DIGITS as usize || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    let now = Utc::now().timestamp();
    let mut matched_step = None;
    for step_offset in [-1i64, 0, 1] {
        let at = now + step_offset * TOTP_STEP_SECS;
        if let Ok(expected) = compute_code(secret_base32, at) {
            if bool::from(expected.as_bytes().ct_eq(cleaned.as_bytes())) {
                matched_step = Some(at / TOTP_STEP_SECS);
            }
        }
    }
    matched_step
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_totp_roundtrip() {
        let secret = generate_secret();
        let now = Utc::now().timestamp();
        let code = compute_code(&secret, now).unwrap();
        assert_eq!(code.len(), 6);
        let step = verify_code(&secret, &code).unwrap();
        assert!((step - now / TOTP_STEP_SECS).abs() <= 1);
        assert!(verify_code(&secret, "000000").is_none() || code == "000000");
    }
}
