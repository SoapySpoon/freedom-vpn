#![forbid(unsafe_code)]

//! Signed client provisioning leases.
//!
//! A lease binds a client public key to one gateway and a pair of assigned
//! tunnel addresses. It contains no client private key. The control plane
//! signs leases; the client verifies the signature, local key binding, signed
//! gateway directory membership, address allocation, and expiry.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use freedom_directory::VerifiedDirectory;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const CLIENT_LEASE_SCHEMA_VERSION: u32 = 1;
pub const MAX_LEASE_LIFETIME_SECS: u64 = 24 * 60 * 60;
pub const MAX_FUTURE_ISSUED_AT_SKEW_SECS: u64 = 5 * 60;
pub const MAX_LEASE_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_LEASE_ENVELOPE_BYTES: usize = 32 * 1024;
const SIGNING_CONTEXT: &[u8] = b"FREEDOM VPN client lease v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientLeasePayload {
    pub schema_version: u32,
    /// Monotonically increasing for each client public key.
    pub sequence: u64,
    pub gateway_id: String,
    /// Canonical standard Base64 encoding of the client's 32-byte public key.
    pub client_public_key: String,
    /// Assigned host address without a prefix length.
    pub client_ipv4_address: String,
    /// Assigned host address without a prefix length.
    pub client_ipv6_address: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedLeaseEnvelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientLease {
    payload: ClientLeasePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    EnvelopeTooLarge,
    PayloadTooLarge,
    InvalidEnvelope,
    InvalidBase64,
    InvalidSignatureEncoding,
    InvalidTrustRoot,
    SignatureVerificationFailed,
    UnsupportedSchemaVersion(u32),
    InvalidSequence,
    Rollback { received: u64, minimum: u64 },
    InvalidTimeWindow,
    NotYetValid,
    Expired,
    LifetimeTooLong,
    InvalidGatewayId,
    UnknownGateway,
    InvalidClientPublicKey,
    ClientKeyMismatch,
    InvalidClientIpv4Address,
    InvalidClientIpv6Address,
    AddressOutsideGatewayNetwork,
}

impl VerifiedClientLease {
    /// Verify a lease against a separately pinned provisioning signing key.
    /// The expected client key must come from locally generated key material.
    pub fn verify(
        envelope_json: &str,
        trusted_provisioning_key: &[u8; 32],
        now_unix_secs: u64,
        minimum_sequence: u64,
        expected_client_public_key: &str,
        directory: &VerifiedDirectory,
    ) -> Result<Self, LeaseError> {
        if envelope_json.len() > MAX_LEASE_ENVELOPE_BYTES {
            return Err(LeaseError::EnvelopeTooLarge);
        }
        let envelope: SignedLeaseEnvelope =
            serde_json::from_str(envelope_json).map_err(|_| LeaseError::InvalidEnvelope)?;
        let payload_bytes = STANDARD
            .decode(&envelope.payload)
            .map_err(|_| LeaseError::InvalidBase64)?;
        if STANDARD.encode(&payload_bytes) != envelope.payload {
            return Err(LeaseError::InvalidBase64);
        }
        if payload_bytes.is_empty() || payload_bytes.len() > MAX_LEASE_PAYLOAD_BYTES {
            return Err(LeaseError::PayloadTooLarge);
        }
        let signature_bytes = STANDARD
            .decode(&envelope.signature)
            .map_err(|_| LeaseError::InvalidBase64)?;
        if signature_bytes.len() != 64 || STANDARD.encode(&signature_bytes) != envelope.signature {
            return Err(LeaseError::InvalidSignatureEncoding);
        }

        let verifying_key = VerifyingKey::from_bytes(trusted_provisioning_key)
            .map_err(|_| LeaseError::InvalidTrustRoot)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| LeaseError::InvalidSignatureEncoding)?;
        let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
        signed_message.extend_from_slice(SIGNING_CONTEXT);
        signed_message.extend_from_slice(&payload_bytes);
        verifying_key
            .verify(&signed_message, &signature)
            .map_err(|_| LeaseError::SignatureVerificationFailed)?;

        let payload: ClientLeasePayload =
            serde_json::from_slice(&payload_bytes).map_err(|_| LeaseError::InvalidEnvelope)?;
        validate_payload(
            &payload,
            now_unix_secs,
            minimum_sequence,
            expected_client_public_key,
            directory,
        )?;
        Ok(Self { payload })
    }

    pub fn sequence(&self) -> u64 {
        self.payload.sequence
    }

    pub fn gateway_id(&self) -> &str {
        &self.payload.gateway_id
    }

    pub fn client_public_key(&self) -> &str {
        &self.payload.client_public_key
    }

    pub fn interface_addresses(&self) -> [String; 2] {
        [
            format!("{}/32", self.payload.client_ipv4_address),
            format!("{}/128", self.payload.client_ipv6_address),
        ]
    }

    pub fn expires_at(&self) -> u64 {
        self.payload.expires_at
    }
}

/// Sign a lease after validating its contents against the current verified
/// gateway directory. The signing key belongs to the control plane and must
/// never be distributed to clients or gateways.
pub fn sign_lease(
    payload: &ClientLeasePayload,
    signing_key: &SigningKey,
    now_unix_secs: u64,
    directory: &VerifiedDirectory,
) -> Result<String, LeaseError> {
    validate_payload(
        payload,
        now_unix_secs,
        1,
        &payload.client_public_key,
        directory,
    )?;
    let payload_bytes =
        serde_json::to_vec(payload).map_err(|_| LeaseError::InvalidEnvelope)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_LEASE_PAYLOAD_BYTES {
        return Err(LeaseError::PayloadTooLarge);
    }

    let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
    signed_message.extend_from_slice(SIGNING_CONTEXT);
    signed_message.extend_from_slice(&payload_bytes);
    let signature = signing_key.sign(&signed_message);
    let envelope = SignedLeaseEnvelope {
        payload: STANDARD.encode(&payload_bytes),
        signature: STANDARD.encode(signature.to_bytes()),
    };
    let encoded =
        serde_json::to_string(&envelope).map_err(|_| LeaseError::InvalidEnvelope)?;
    if encoded.len() > MAX_LEASE_ENVELOPE_BYTES {
        return Err(LeaseError::EnvelopeTooLarge);
    }
    Ok(encoded)
}

fn validate_payload(
    payload: &ClientLeasePayload,
    now_unix_secs: u64,
    minimum_sequence: u64,
    expected_client_public_key: &str,
    directory: &VerifiedDirectory,
) -> Result<(), LeaseError> {
    if payload.schema_version != CLIENT_LEASE_SCHEMA_VERSION {
        return Err(LeaseError::UnsupportedSchemaVersion(payload.schema_version));
    }
    if payload.sequence == 0 {
        return Err(LeaseError::InvalidSequence);
    }
    if payload.sequence < minimum_sequence {
        return Err(LeaseError::Rollback {
            received: payload.sequence,
            minimum: minimum_sequence,
        });
    }
    if payload.expires_at <= payload.issued_at {
        return Err(LeaseError::InvalidTimeWindow);
    }
    if payload.expires_at - payload.issued_at > MAX_LEASE_LIFETIME_SECS {
        return Err(LeaseError::LifetimeTooLong);
    }
    if payload
        .issued_at
        .saturating_sub(now_unix_secs)
        > MAX_FUTURE_ISSUED_AT_SKEW_SECS
    {
        return Err(LeaseError::NotYetValid);
    }
    if now_unix_secs >= payload.expires_at {
        return Err(LeaseError::Expired);
    }
    if !valid_gateway_id(&payload.gateway_id) {
        return Err(LeaseError::InvalidGatewayId);
    }
    validate_public_key(&payload.client_public_key)?;
    validate_public_key(expected_client_public_key)?;
    if payload.client_public_key != expected_client_public_key {
        return Err(LeaseError::ClientKeyMismatch);
    }

    let gateway = directory
        .gateway(&payload.gateway_id)
        .ok_or(LeaseError::UnknownGateway)?;
    let ipv4_network: Ipv4Net = gateway
        .client_ipv4_network
        .parse()
        .map_err(|_| LeaseError::AddressOutsideGatewayNetwork)?;
    let ipv6_network: Ipv6Net = gateway
        .client_ipv6_prefix
        .parse()
        .map_err(|_| LeaseError::AddressOutsideGatewayNetwork)?;
    let client_ipv4: Ipv4Addr = payload
        .client_ipv4_address
        .parse()
        .map_err(|_| LeaseError::InvalidClientIpv4Address)?;
    let client_ipv6: Ipv6Addr = payload
        .client_ipv6_address
        .parse()
        .map_err(|_| LeaseError::InvalidClientIpv6Address)?;
    let server_ipv4: Ipv4Addr = gateway
        .server_ipv4_address
        .parse()
        .map_err(|_| LeaseError::AddressOutsideGatewayNetwork)?;
    let server_ipv6: Ipv6Addr = gateway
        .server_ipv6_address
        .parse()
        .map_err(|_| LeaseError::AddressOutsideGatewayNetwork)?;

    if client_ipv4.to_string() != payload.client_ipv4_address
        || client_ipv6.to_string() != payload.client_ipv6_address
        || !ipv4_network.contains(&client_ipv4)
        || client_ipv4 == ipv4_network.network()
        || client_ipv4 == ipv4_network.broadcast()
        || client_ipv4 == server_ipv4
        || client_ipv4.is_unspecified()
        || client_ipv4.is_multicast()
        || client_ipv4.is_loopback()
    {
        return Err(LeaseError::AddressOutsideGatewayNetwork);
    }
    if !ipv6_network.contains(&client_ipv6)
        || client_ipv6 == ipv6_network.network()
        || client_ipv6 == server_ipv6
        || client_ipv6.is_unspecified()
        || client_ipv6.is_multicast()
        || client_ipv6.is_loopback()
    {
        return Err(LeaseError::AddressOutsideGatewayNetwork);
    }
    Ok(())
}

fn valid_gateway_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn validate_public_key(value: &str) -> Result<(), LeaseError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| LeaseError::InvalidClientPublicKey)?;
    if decoded.len() != 32 || decoded.iter().all(|byte| *byte == 0) || STANDARD.encode(&decoded) != value {
        return Err(LeaseError::InvalidClientPublicKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use freedom_directory::{VerifiedDirectory, DIRECTORY_SCHEMA_VERSION};
    use serde_json::json;

    const DIRECTORY_CONTEXT: &[u8] = b"FREEDOM VPN gateway directory v1\0";

    fn verified_directory() -> (VerifiedDirectory, SigningKey) {
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let payload = json!({
            "schema_version": DIRECTORY_SCHEMA_VERSION,
            "sequence": 1,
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
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        let mut message = DIRECTORY_CONTEXT.to_vec();
        message.extend_from_slice(&bytes);
        let signature = key.sign(&message);
        let envelope = json!({
            "payload": STANDARD.encode(bytes),
            "signature": STANDARD.encode(signature.to_bytes())
        }).to_string();
        let directory = VerifiedDirectory::verify(
            &envelope,
            key.verifying_key().as_bytes(),
            1500,
            1,
        ).unwrap();
        (directory, key)
    }

    fn valid_lease(client_key: &str) -> ClientLeasePayload {
        ClientLeasePayload {
            schema_version: CLIENT_LEASE_SCHEMA_VERSION,
            sequence: 1,
            gateway_id: "gateway-test".into(),
            client_public_key: client_key.into(),
            client_ipv4_address: "10.8.0.2".into(),
            client_ipv6_address: "fd00:8::2".into(),
            issued_at: 1400,
            expires_at: 1800,
        }
    }

    fn client_public_key() -> String {
        STANDARD.encode([2_u8; 32])
    }

    #[test]
    fn signs_and_verifies_a_key_bound_client_lease() {
        let (directory, _) = verified_directory();
        let control_plane_key = SigningKey::from_bytes(&[9_u8; 32]);
        let lease = valid_lease(&client_public_key());
        let envelope = sign_lease(&lease, &control_plane_key, 1500, &directory).unwrap();
        let verified = VerifiedClientLease::verify(
            &envelope,
            control_plane_key.verifying_key().as_bytes(),
            1500,
            1,
            &client_public_key(),
            &directory,
        ).unwrap();

        assert_eq!(verified.gateway_id(), "gateway-test");
        assert_eq!(verified.interface_addresses(), ["10.8.0.2/32", "fd00:8::2/128"]);
    }

    #[test]
    fn rejects_lease_for_another_client_key() {
        let (directory, _) = verified_directory();
        let control_plane_key = SigningKey::from_bytes(&[9_u8; 32]);
        let lease = valid_lease(&client_public_key());
        let envelope = sign_lease(&lease, &control_plane_key, 1500, &directory).unwrap();

        assert_eq!(
            VerifiedClientLease::verify(
                &envelope,
                control_plane_key.verifying_key().as_bytes(),
                1500,
                1,
                &STANDARD.encode([3_u8; 32]),
                &directory,
            ),
            Err(LeaseError::ClientKeyMismatch)
        );
    }

    #[test]
    fn rejects_address_outside_signed_gateway_subnet() {
        let (directory, _) = verified_directory();
        let control_plane_key = SigningKey::from_bytes(&[9_u8; 32]);
        let mut lease = valid_lease(&client_public_key());
        lease.client_ipv4_address = "10.9.0.2".into();
        assert_eq!(
            sign_lease(&lease, &control_plane_key, 1500, &directory),
            Err(LeaseError::AddressOutsideGatewayNetwork)
        );
    }

    #[test]
    fn rejects_expired_lease() {
        let (directory, _) = verified_directory();
        let control_plane_key = SigningKey::from_bytes(&[9_u8; 32]);
        let mut lease = valid_lease(&client_public_key());
        lease.expires_at = 1499;
        assert_eq!(
            sign_lease(&lease, &control_plane_key, 1500, &directory),
            Err(LeaseError::Expired)
        );
    }
}
