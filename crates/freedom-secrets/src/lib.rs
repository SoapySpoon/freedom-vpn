#![forbid(unsafe_code)]

//! Minimal in-memory handling for WireGuard private-key bytes.
//!
//! This crate does not generate keys, persist them, or provide Windows DPAPI
//! protection. It ensures private-key values are not accidentally printable
//! or serializable and that owned key bytes are zeroized on drop.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::fmt;
use zeroize::Zeroize;

pub const WIREGUARD_KEY_BYTES: usize = 32;

pub struct PrivateKey {
    bytes: [u8; WIREGUARD_KEY_BYTES],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKeyError {
    InvalidBase64,
    NonCanonicalBase64,
    InvalidLength,
    AllZero,
}

impl PrivateKey {
    /// Parse a canonical standard-Base64 WireGuard private key.
    /// The caller must avoid retaining the source string longer than needed.
    pub fn from_base64(encoded: &str) -> Result<Self, PrivateKeyError> {
        if encoded.len() > 44 {
            return Err(PrivateKeyError::InvalidLength);
        }
        let mut decoded = STANDARD
            .decode(encoded)
            .map_err(|_| PrivateKeyError::InvalidBase64)?;

        if STANDARD.encode(&decoded) != encoded {
            decoded.zeroize();
            return Err(PrivateKeyError::NonCanonicalBase64);
        }
        if decoded.len() != WIREGUARD_KEY_BYTES {
            decoded.zeroize();
            return Err(PrivateKeyError::InvalidLength);
        }

        let mut bytes = [0_u8; WIREGUARD_KEY_BYTES];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();

        if bytes.iter().all(|byte| *byte == 0) {
            bytes.zeroize();
            return Err(PrivateKeyError::AllZero);
        }

        Ok(Self { bytes })
    }

    /// Construct from bytes supplied by a trusted key-generation or
    /// platform-storage component. The caller retains responsibility for
    /// zeroizing its original input buffer.
    pub fn from_bytes(bytes: &[u8; WIREGUARD_KEY_BYTES]) -> Result<Self, PrivateKeyError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(PrivateKeyError::AllZero);
        }
        Ok(Self { bytes: *bytes })
    }

    /// Explicitly expose the key to a narrowly scoped tunnel adapter.
    /// Do not log, serialize, or retain the returned reference.
    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8; WIREGUARD_KEY_BYTES]) -> T) -> T {
        operation(&self.bytes)
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    #[test]
    fn parses_key_and_exposes_bytes_only_through_explicit_closure() {
        let key = PrivateKey::from_base64(VALID_KEY).unwrap();
        assert!(key.with_bytes(|bytes| bytes.iter().all(|byte| *byte == 1)));
    }

    #[test]
    fn debug_output_is_redacted() {
        let key = PrivateKey::from_base64(VALID_KEY).unwrap();
        let debug = format!("{key:?}");
        assert_eq!(debug, "PrivateKey([REDACTED])");
        assert!(!debug.contains(VALID_KEY));
    }

    #[test]
    fn rejects_invalid_base64() {
        assert!(matches!(
            PrivateKey::from_base64("not-base64"),
            Err(PrivateKeyError::InvalidBase64)
        ));
    }

    #[test]
    fn rejects_wrong_key_length() {
        assert!(matches!(
            PrivateKey::from_base64("AQ=="),
            Err(PrivateKeyError::InvalidLength)
        ));
    }

    #[test]
    fn rejects_oversized_key_text_before_decoding() {
        let oversized = "A".repeat(45);
        assert!(matches!(
            PrivateKey::from_base64(&oversized),
            Err(PrivateKeyError::InvalidLength)
        ));
    }

    #[test]
    fn rejects_all_zero_key() {
        let zero_key = STANDARD.encode([0_u8; WIREGUARD_KEY_BYTES]);
        assert!(matches!(
            PrivateKey::from_base64(&zero_key),
            Err(PrivateKeyError::AllZero)
        ));
    }

    #[test]
    fn rejects_non_canonical_base64() {
        assert!(matches!(
            PrivateKey::from_base64("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"),
            Err(PrivateKeyError::InvalidBase64 | PrivateKeyError::NonCanonicalBase64)
        ));
    }
}
