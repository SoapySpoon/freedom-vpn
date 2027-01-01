#![forbid(unsafe_code)]

//! Verification for signed gateway-directory snapshots.
//!
//! The caller supplies the trusted Ed25519 root public key and the minimum
//! accepted sequence number. The Windows runtime integrates this verifier
//! with a protected monotonic sequence store; trust-root provisioning remains
//! part of the signed application release process.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use freedom_config::{ClientConfig, ConfigError, DnsMode, Gateway};
use serde::Deserialize;

pub const DIRECTORY_SCHEMA_VERSION: u32 = 3;
const SIGNING_CONTEXT: &[u8] = b"FREEDOM VPN gateway directory v1\0";
pub const MAX_ENVELOPE_BYTES: usize = 512 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_DIRECTORY_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;
pub const MAX_FUTURE_ISSUED_AT_SKEW_SECS: u64 = 5 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedEnvelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryPayload {
    pub schema_version: u32,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub gateways: Vec<Gateway>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDirectory {
    payload: DirectoryPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryError {
    EnvelopeTooLarge,
    InvalidEnvelope(String),
    PayloadTooLarge,
    InvalidBase64,
    InvalidSignatureEncoding,
    InvalidTrustRoot,
    SignatureVerificationFailed,
    InvalidPayload(String),
    UnsupportedSchemaVersion(u32),
    InvalidSequence,
    SequenceExhausted,
    InvalidTimeWindow,
    NotYetValid,
    Expired,
    LifetimeTooLong,
    Rollback { received: u64, minimum: u64 },
    InvalidGatewayConfiguration(ConfigError),
}

/// Stateful verifier that rejects replayed directory sequence numbers
/// during the lifetime of this object. The caller must persist the last
/// accepted sequence in protected storage to retain this property across
/// process restarts and disk restoration.
#[derive(Debug)]
pub struct DirectoryVerifier {
    trusted_root_public_key: [u8; 32],
    last_accepted_sequence: Option<u64>,
}

impl DirectoryVerifier {
    pub const fn new(
        trusted_root_public_key: [u8; 32],
        last_accepted_sequence: Option<u64>,
    ) -> Self {
        Self {
            trusted_root_public_key,
            last_accepted_sequence,
        }
    }

    pub const fn last_accepted_sequence(&self) -> Option<u64> {
        self.last_accepted_sequence
    }

    pub fn verify_and_advance(
        &mut self,
        envelope_json: &str,
        now_unix_secs: u64,
    ) -> Result<VerifiedDirectory, DirectoryError> {
        let minimum_sequence = match self.last_accepted_sequence {
            Some(sequence) => sequence
                .checked_add(1)
                .ok_or(DirectoryError::SequenceExhausted)?,
            None => 1,
        };
        let verified = VerifiedDirectory::verify(
            envelope_json,
            &self.trusted_root_public_key,
            now_unix_secs,
            minimum_sequence,
        )?;
        self.last_accepted_sequence = Some(verified.sequence());
        Ok(verified)
    }
}

impl VerifiedDirectory {
    /// Verify a signed directory snapshot.
    ///
    /// The Ed25519 signature covers a fixed domain separator followed by
    /// the exact decoded payload bytes, not a re-serialized JSON
    /// representation. The minimum sequence must come from durable trusted
    /// local state to prevent rollback across application restarts.
    pub fn verify(
        envelope_json: &str,
        trusted_root_public_key: &[u8; 32],
        now_unix_secs: u64,
        minimum_sequence: u64,
    ) -> Result<Self, DirectoryError> {
        if envelope_json.len() > MAX_ENVELOPE_BYTES {
            return Err(DirectoryError::EnvelopeTooLarge);
        }

        let envelope: SignedEnvelope = serde_json::from_str(envelope_json)
            .map_err(|error| DirectoryError::InvalidEnvelope(error.to_string()))?;

        let payload_bytes = decode_canonical_base64(&envelope.payload)?;
        if payload_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(DirectoryError::PayloadTooLarge);
        }
        let signature_bytes = decode_canonical_base64(&envelope.signature)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| DirectoryError::InvalidSignatureEncoding)?;

        let verifying_key = VerifyingKey::from_bytes(trusted_root_public_key)
            .map_err(|_| DirectoryError::InvalidTrustRoot)?;
        let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
        signed_message.extend_from_slice(SIGNING_CONTEXT);
        signed_message.extend_from_slice(&payload_bytes);
        verifying_key
            .verify_strict(&signed_message, &signature)
            .map_err(|_| DirectoryError::SignatureVerificationFailed)?;

        let payload: DirectoryPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|error| DirectoryError::InvalidPayload(error.to_string()))?;

        validate_payload(&payload, now_unix_secs, minimum_sequence)?;

        Ok(Self { payload })
    }

    pub fn payload(&self) -> &DirectoryPayload {
        &self.payload
    }

    pub fn gateways(&self) -> &[Gateway] {
        &self.payload.gateways
    }

    pub fn sequence(&self) -> u64 {
        self.payload.sequence
    }

    /// Return a gateway only from this signature-verified directory.
    pub fn gateway(&self, gateway_id: &str) -> Option<&Gateway> {
        self.payload
            .gateways
            .iter()
            .find(|gateway| gateway.id == gateway_id)
    }

    /// Build a client configuration from this already verified directory.
    /// The selected gateway becomes the default, and the signed DNS resolver
    /// list is carried into the generated WireGuard configuration.
    pub fn client_config(&self, default_gateway: &str) -> Result<ClientConfig, DirectoryError> {
        let selected_gateway = self.gateway(default_gateway).ok_or_else(|| {
            DirectoryError::InvalidGatewayConfiguration(ConfigError::DefaultGatewayMissing(
                default_gateway.to_owned(),
            ))
        })?;
        let config = ClientConfig {
            schema_version: freedom_config::CURRENT_SCHEMA_VERSION,
            default_gateway: default_gateway.to_owned(),
            dns_mode: DnsMode::TunnelOnly,
            dns_servers: vec![
                selected_gateway.server_ipv4_address.clone(),
                selected_gateway.server_ipv6_address.clone(),
            ],
            gateways: self.payload.gateways.clone(),
        };
        config
            .validate()
            .map_err(DirectoryError::InvalidGatewayConfiguration)?;
        Ok(config)
    }
}

fn decode_canonical_base64(value: &str) -> Result<Vec<u8>, DirectoryError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| DirectoryError::InvalidBase64)?;
    if STANDARD.encode(&decoded) != value {
        return Err(DirectoryError::InvalidBase64);
    }
    Ok(decoded)
}

fn validate_payload(
    payload: &DirectoryPayload,
    now: u64,
    minimum_sequence: u64,
) -> Result<(), DirectoryError> {
    if payload.schema_version != DIRECTORY_SCHEMA_VERSION {
        return Err(DirectoryError::UnsupportedSchemaVersion(
            payload.schema_version,
        ));
    }
    if payload.sequence == 0 {
        return Err(DirectoryError::InvalidSequence);
    }
    if payload.sequence < minimum_sequence {
        return Err(DirectoryError::Rollback {
            received: payload.sequence,
            minimum: minimum_sequence,
        });
    }
    if payload.expires_at <= payload.issued_at {
        return Err(DirectoryError::InvalidTimeWindow);
    }
    if payload.expires_at - payload.issued_at > MAX_DIRECTORY_LIFETIME_SECS {
        return Err(DirectoryError::LifetimeTooLong);
    }
    if payload.issued_at.saturating_sub(now) > MAX_FUTURE_ISSUED_AT_SKEW_SECS {
        return Err(DirectoryError::NotYetValid);
    }
    if now >= payload.expires_at {
        return Err(DirectoryError::Expired);
    }

    let default_gateway = payload
        .gateways
        .first()
        .map(|gateway| gateway.id.clone())
        .unwrap_or_default();
    let config = ClientConfig {
        schema_version: freedom_config::CURRENT_SCHEMA_VERSION,
        default_gateway,
        dns_mode: DnsMode::TunnelOnly,
        dns_servers: payload
            .gateways
            .first()
            .map(|gateway| {
                vec![
                    gateway.server_ipv4_address.clone(),
                    gateway.server_ipv6_address.clone(),
                ]
            })
            .unwrap_or_default(),
        gateways: payload.gateways.clone(),
    };
    config
        .validate()
        .map_err(DirectoryError::InvalidGatewayConfiguration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};

    const PAYLOAD: &str = r#"{
        "schema_version": 3,
        "sequence": 4,
        "issued_at": 1000,
        "expires_at": 2000,
                "gateways": [{
            "id": "gateway-test",
            "name": "Test gateway",
            "endpoint": "198.51.100.10:51820",
            "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "client_ipv4_network": "10.8.0.0/24",
            "client_ipv6_prefix": "fd00:8::/64",
            "server_ipv4_address": "10.8.0.1",
            "server_ipv6_address": "fd00:8::1"
        }]
    }"#;

    fn signed_envelope(payload: &str, key: &SigningKey) -> String {
        let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload.len());
        signed_message.extend_from_slice(SIGNING_CONTEXT);
        signed_message.extend_from_slice(payload.as_bytes());
        let signature = key.sign(&signed_message);
        serde_json::json!({
            "payload": STANDARD.encode(payload.as_bytes()),
            "signature": STANDARD.encode(signature.to_bytes())
        })
        .to_string()
    }

    fn root_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn stateful_verifier_rejects_replayed_sequence() {
        let key = root_key();
        let envelope = signed_envelope(PAYLOAD, &key);
        let mut verifier = DirectoryVerifier::new(key.verifying_key().to_bytes(), None);

        assert_eq!(
            verifier
                .verify_and_advance(&envelope, 1500)
                .unwrap()
                .sequence(),
            4
        );
        assert_eq!(verifier.last_accepted_sequence(), Some(4));
        assert_eq!(
            verifier.verify_and_advance(&envelope, 1500),
            Err(DirectoryError::Rollback {
                received: 4,
                minimum: 5
            })
        );
        assert_eq!(verifier.last_accepted_sequence(), Some(4));
    }

    #[test]
    fn verifies_valid_signed_directory() {
        let key = root_key();
        let envelope = signed_envelope(PAYLOAD, &key);
        let verified =
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 4).unwrap();
        assert_eq!(verified.sequence(), 4);
        assert_eq!(verified.gateways()[0].id, "gateway-test");
    }

    #[test]
    fn rejects_payload_tampering() {
        let key = root_key();
        let envelope = signed_envelope(PAYLOAD, &key);
        let changed_payload = PAYLOAD.replace("\"sequence\": 4", "\"sequence\": 5");
        let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        value["payload"] = serde_json::Value::String(STANDARD.encode(changed_payload.as_bytes()));
        let tampered = value.to_string();

        assert_eq!(
            VerifiedDirectory::verify(&tampered, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rejects_wrong_trust_root() {
        let key = root_key();
        let other = SigningKey::from_bytes(&[8_u8; 32]);
        let envelope = signed_envelope(PAYLOAD, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &other.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rejects_expired_directory() {
        let key = root_key();
        let envelope = signed_envelope(PAYLOAD, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 2000, 0),
            Err(DirectoryError::Expired)
        );
    }

    #[test]
    fn rejects_zero_sequence() {
        let key = root_key();
        let payload = PAYLOAD.replace("\"sequence\": 4", "\"sequence\": 0");
        let envelope = signed_envelope(&payload, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::InvalidSequence)
        );
    }

    #[test]
    fn verified_directory_builds_gateway_specific_dns_configuration() {
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let envelope = signed_envelope(PAYLOAD, &key);
        let verified =
            VerifiedDirectory::verify(&envelope, key.verifying_key().as_bytes(), 1500, 1)
                .expect("valid signed directory");
        let config = verified
            .client_config("gateway-test")
            .expect("gateway config");
        assert_eq!(config.dns_servers, vec!["10.8.0.1", "fd00:8::1"]);
        assert_eq!(config.default_gateway, "gateway-test");
    }

    #[test]
    fn rejects_empty_gateway_list() {
        let key = root_key();
        let payload =
            r#"{"schema_version":3,"sequence":4,"issued_at":1000,"expires_at":2000,"gateways":[]}"#;
        let envelope = signed_envelope(&payload, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::InvalidGatewayConfiguration(
                ConfigError::NoGateways
            ))
        );
    }

    #[test]
    fn rejects_oversized_envelope_before_parsing() {
        let key = root_key();
        let oversized = " ".repeat(MAX_ENVELOPE_BYTES + 1);
        assert_eq!(
            VerifiedDirectory::verify(&oversized, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::EnvelopeTooLarge)
        );
    }

    #[test]
    fn rejects_rollback() {
        let key = root_key();
        let envelope = signed_envelope(PAYLOAD, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 5),
            Err(DirectoryError::Rollback {
                received: 4,
                minimum: 5
            })
        );
    }

    #[test]
    fn rejects_excessive_lifetime() {
        let key = root_key();
        let payload = PAYLOAD.replace("\"expires_at\": 2000", "\"expires_at\": 700000");
        let envelope = signed_envelope(&payload, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::LifetimeTooLong)
        );
    }

    #[test]
    fn rejects_not_yet_valid_directory() {
        let key = root_key();
        let payload = PAYLOAD
            .replace("\"issued_at\": 1000", "\"issued_at\": 2000")
            .replace("\"expires_at\": 2000", "\"expires_at\": 3000");
        let envelope = signed_envelope(&payload, &key);
        assert_eq!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1000, 0),
            Err(DirectoryError::NotYetValid)
        );
    }

    #[test]
    fn rejects_unknown_payload_fields_even_with_valid_signature() {
        let key = root_key();
        let payload = PAYLOAD.replace(
            "\"schema_version\": 3,",
            "\"schema_version\": 3, \"unexpected\": true,",
        );
        let envelope = signed_envelope(&payload, &key);
        assert!(matches!(
            VerifiedDirectory::verify(&envelope, &key.verifying_key().to_bytes(), 1500, 0),
            Err(DirectoryError::InvalidPayload(_))
        ));
    }
}
