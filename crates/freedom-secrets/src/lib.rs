#![forbid(unsafe_code)]

//! Minimal in-memory handling for WireGuard private-key bytes.
//!
//! This crate does not generate keys, persist them, or provide Windows DPAPI
//! protection. It ensures private-key values are not accidentally printable
//! or serializable and that owned key bytes are zeroized on drop.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const WIREGUARD_KEY_BYTES: usize = 32;

pub struct PrivateKey {
    bytes: [u8; WIREGUARD_KEY_BYTES],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; WIREGUARD_KEY_BYTES],
}

pub struct KeyPair {
    private_key: PrivateKey,
    public_key: PublicKey,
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

    /// Create a temporary Base64 representation that is zeroized on drop.
    /// The callback must not retain or log the supplied string.
    pub fn with_base64<T>(&self, operation: impl FnOnce(&str) -> T) -> T {
        let encoded = Zeroizing::new(STANDARD.encode(&self.bytes));
        operation(&encoded)
    }
}

impl PublicKey {
    pub fn from_base64(encoded: &str) -> Result<Self, PrivateKeyError> {
        if encoded.len() > 44 {
            return Err(PrivateKeyError::InvalidLength);
        }
        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| PrivateKeyError::InvalidBase64)?;
        if STANDARD.encode(&decoded) != encoded {
            return Err(PrivateKeyError::NonCanonicalBase64);
        }
        if decoded.len() != WIREGUARD_KEY_BYTES {
            return Err(PrivateKeyError::InvalidLength);
        }
        let mut bytes = [0_u8; WIREGUARD_KEY_BYTES];
        bytes.copy_from_slice(&decoded);
        Ok(Self { bytes })
    }

    pub fn to_base64(self) -> String {
        STANDARD.encode(self.bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; WIREGUARD_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PublicKey")
            .field(&self.to_base64())
            .finish()
    }
}

impl KeyPair {
    pub fn new(private_key: PrivateKey, public_key: PublicKey) -> Self {
        Self {
            private_key,
            public_key,
        }
    }

    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .write_str("KeyPair { private_key: [REDACTED], public_key: ")
            .and_then(|()| fmt::Debug::fmt(&self.public_key, formatter))
            .and_then(|()| formatter.write_str(" }"))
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
    fn public_key_round_trips_canonical_base64() {
        let public = PublicKey::from_base64(VALID_KEY).unwrap();
        assert_eq!(public.to_base64(), VALID_KEY);
    }

    #[test]
    fn keypair_debug_redacts_private_key() {
        let private = PrivateKey::from_base64(VALID_KEY).unwrap();
        let public =
            PublicKey::from_base64("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=").unwrap();
        let pair = KeyPair::new(private, public);
        let debug = format!("{pair:?}");
        assert!(debug.contains("[REDACTED]"));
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
