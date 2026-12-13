//! TOTP codes from an `otpauth://totp/...` URI or a bare base32 secret.

use std::time::{SystemTime, UNIX_EPOCH};

use totp_rs::{Algorithm, Builder, Secret};
use zeroize::Zeroizing;

/// The current code and the seconds until it changes.
pub fn current_code(secret: &str) -> Result<(Zeroizing<String>, u64), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    code_at(secret, now)
}

/// The code at a given Unix time, and the seconds left in its step.
pub fn code_at(secret: &str, time: u64) -> Result<(Zeroizing<String>, u64), String> {
    let spec = secret.trim();
    let (key, algorithm, digits, period) = if spec.to_ascii_lowercase().starts_with("otpauth://") {
        let url = url::Url::parse(spec).map_err(|_| "not a valid otpauth:// link".to_string())?;
        if url.host_str() != Some("totp") {
            return Err("only time-based (totp) codes are supported".into());
        }
        let mut key = None;
        let mut algorithm = Algorithm::SHA1;
        let mut digits = 6u8;
        let mut period = 30u64;
        for (k, v) in url.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => key = Some(Zeroizing::new(v.into_owned())),
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::SHA1,
                        "SHA256" => Algorithm::SHA256,
                        "SHA512" => Algorithm::SHA512,
                        other => return Err(format!("unknown TOTP algorithm {other}")),
                    }
                }
                "digits" => digits = v.parse().map_err(|_| "bad digits in otpauth link")?,
                "period" => period = v.parse().map_err(|_| "bad period in otpauth link")?,
                _ => {}
            }
        }
        (key.ok_or("the otpauth link has no secret")?, algorithm, digits, period)
    } else {
        (Zeroizing::new(spec.to_owned()), Algorithm::SHA1, 6, 30)
    };
    if !(6..=8).contains(&digits) {
        return Err("TOTP codes must have 6 to 8 digits".into());
    }
    if !(1..=300).contains(&period) {
        return Err("TOTP period must be 1 to 300 seconds".into());
    }
    let cleaned: String = key.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let cleaned = Zeroizing::new(cleaned.to_ascii_uppercase().trim_end_matches('=').to_owned());
    let secret = Secret::try_from_base32(cleaned.as_str())
        .map_err(|_| "the TOTP secret is not valid base32".to_string())?;
    if secret.as_ref().len() < 10 {
        return Err("the TOTP secret is too short".into());
    }
    let totp = Builder::new()
        .with_algorithm(algorithm)
        .with_digits(digits)
        .with_step_duration(period)
        .with_secret(secret)
        .build_noncompliant();
    let code = Zeroizing::new(totp.generate(time).to_string());
    Ok((code, period - time % period))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 test vectors, SHA-1, 8 digits; secret "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        let uri = format!("otpauth://totp/x?secret={RFC_SECRET}&digits=8");
        assert_eq!(code_at(&uri, 59).unwrap().0.as_str(), "94287082");
        assert_eq!(code_at(&uri, 1111111109).unwrap().0.as_str(), "07081804");
        assert_eq!(code_at(&uri, 2000000000).unwrap().0.as_str(), "69279037");
    }

    #[test]
    fn bare_secrets_and_spacing() {
        let (a, left) = code_at("jbsw y3dp ehpk 3pxp", 30).unwrap();
        let (b, _) = code_at("JBSWY3DPEHPK3PXP", 31).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 6);
        assert_eq!(left, 30);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(code_at("not base32 !!", 0).is_err());
        assert!(code_at("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", 0).is_err());
        assert!(code_at("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12", 0).is_err());
    }
}
