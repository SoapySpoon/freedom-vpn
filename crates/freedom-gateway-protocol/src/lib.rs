#![forbid(unsafe_code)]

//! Signed, short-lived commands delivered from the control plane to gateway
//! agents. Agents must verify commands before changing WireGuard peers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const GATEWAY_COMMAND_SCHEMA_VERSION: u32 = 1;
pub const MAX_COMMAND_LIFETIME_SECS: u64 = 10 * 60;
pub const MAX_FUTURE_ISSUED_AT_SKEW_SECS: u64 = 5 * 60;
pub const MAX_COMMAND_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_COMMAND_ENVELOPE_BYTES: usize = 32 * 1024;
const SIGNING_CONTEXT: &[u8] = b"FREEDOM VPN gateway command v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeerAction {
    AddPeer {
        public_key: String,
        ipv4_address: String,
        ipv6_address: String,
    },
    RemovePeer {
        public_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayCommandPayload {
    pub schema_version: u32,
    /// 32 lowercase hexadecimal characters generated uniquely by the control plane.
    pub command_id: String,
    /// Monotonically increasing for each gateway agent.
    pub sequence: u64,
    pub gateway_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub action: PeerAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCommandEnvelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGatewayCommand {
    payload: GatewayCommandPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayCommandError {
    EnvelopeTooLarge,
    PayloadTooLarge,
    InvalidEnvelope,
    InvalidBase64,
    InvalidSignatureEncoding,
    InvalidTrustRoot,
    SignatureVerificationFailed,
    UnsupportedSchemaVersion(u32),
    InvalidCommandId,
    InvalidSequence,
    SequenceRollback { received: u64, minimum: u64 },
    InvalidGatewayId,
    WrongGateway,
    InvalidTimeWindow,
    NotYetValid,
    Expired,
    LifetimeTooLong,
    InvalidPublicKey,
    InvalidIpv4Address,
    InvalidIpv6Address,
}

impl VerifiedGatewayCommand {
    pub fn verify(
        envelope_json: &str,
        trusted_command_key: &[u8; 32],
        now_unix_secs: u64,
        minimum_sequence: u64,
        expected_gateway_id: &str,
    ) -> Result<Self, GatewayCommandError> {
        if envelope_json.len() > MAX_COMMAND_ENVELOPE_BYTES {
            return Err(GatewayCommandError::EnvelopeTooLarge);
        }
        let envelope: SignedCommandEnvelope = serde_json::from_str(envelope_json)
            .map_err(|_| GatewayCommandError::InvalidEnvelope)?;
        let payload_bytes = STANDARD
            .decode(&envelope.payload)
            .map_err(|_| GatewayCommandError::InvalidBase64)?;
        if payload_bytes.is_empty()
            || payload_bytes.len() > MAX_COMMAND_PAYLOAD_BYTES
            || STANDARD.encode(&payload_bytes) != envelope.payload
        {
            return Err(GatewayCommandError::PayloadTooLarge);
        }
        let signature_bytes = STANDARD
            .decode(&envelope.signature)
            .map_err(|_| GatewayCommandError::InvalidBase64)?;
        if signature_bytes.len() != 64 || STANDARD.encode(&signature_bytes) != envelope.signature {
            return Err(GatewayCommandError::InvalidSignatureEncoding);
        }

        let verifying_key = VerifyingKey::from_bytes(trusted_command_key)
            .map_err(|_| GatewayCommandError::InvalidTrustRoot)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| GatewayCommandError::InvalidSignatureEncoding)?;
        let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
        signed_message.extend_from_slice(SIGNING_CONTEXT);
        signed_message.extend_from_slice(&payload_bytes);
        verifying_key
            .verify(&signed_message, &signature)
            .map_err(|_| GatewayCommandError::SignatureVerificationFailed)?;

        let payload: GatewayCommandPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|_| GatewayCommandError::InvalidEnvelope)?;
        validate_payload(
            &payload,
            now_unix_secs,
            minimum_sequence,
            expected_gateway_id,
        )?;
        Ok(Self { payload })
    }

    pub fn command_id(&self) -> &str {
        &self.payload.command_id
    }

    pub fn gateway_id(&self) -> &str {
        &self.payload.gateway_id
    }

    pub fn sequence(&self) -> u64 {
        self.payload.sequence
    }

    pub fn action(&self) -> &PeerAction {
        &self.payload.action
    }

    pub fn expires_at(&self) -> u64 {
        self.payload.expires_at
    }
}

pub fn sign_command(
    payload: &GatewayCommandPayload,
    signing_key: &SigningKey,
    now_unix_secs: u64,
) -> Result<String, GatewayCommandError> {
    validate_payload(payload, now_unix_secs, 1, &payload.gateway_id)?;
    let payload_bytes =
        serde_json::to_vec(payload).map_err(|_| GatewayCommandError::InvalidEnvelope)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_COMMAND_PAYLOAD_BYTES {
        return Err(GatewayCommandError::PayloadTooLarge);
    }
    let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
    signed_message.extend_from_slice(SIGNING_CONTEXT);
    signed_message.extend_from_slice(&payload_bytes);
    let signature = signing_key.sign(&signed_message);
    let envelope = SignedCommandEnvelope {
        payload: STANDARD.encode(&payload_bytes),
        signature: STANDARD.encode(signature.to_bytes()),
    };
    let encoded =
        serde_json::to_string(&envelope).map_err(|_| GatewayCommandError::InvalidEnvelope)?;
    if encoded.len() > MAX_COMMAND_ENVELOPE_BYTES {
        return Err(GatewayCommandError::EnvelopeTooLarge);
    }
    Ok(encoded)
}

fn validate_payload(
    payload: &GatewayCommandPayload,
    now_unix_secs: u64,
    minimum_sequence: u64,
    expected_gateway_id: &str,
) -> Result<(), GatewayCommandError> {
    if payload.schema_version != GATEWAY_COMMAND_SCHEMA_VERSION {
        return Err(GatewayCommandError::UnsupportedSchemaVersion(
            payload.schema_version,
        ));
    }
    if payload.command_id.len() != 32
        || !payload
            .command_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(GatewayCommandError::InvalidCommandId);
    }
    if payload.sequence == 0 {
        return Err(GatewayCommandError::InvalidSequence);
    }
    if payload.sequence < minimum_sequence {
        return Err(GatewayCommandError::SequenceRollback {
            received: payload.sequence,
            minimum: minimum_sequence,
        });
    }
    if !valid_identifier(&payload.gateway_id) {
        return Err(GatewayCommandError::InvalidGatewayId);
    }
    if payload.gateway_id != expected_gateway_id {
        return Err(GatewayCommandError::WrongGateway);
    }
    if payload.expires_at <= payload.issued_at {
        return Err(GatewayCommandError::InvalidTimeWindow);
    }
    if payload.expires_at - payload.issued_at > MAX_COMMAND_LIFETIME_SECS {
        return Err(GatewayCommandError::LifetimeTooLong);
    }
    if payload.issued_at.saturating_sub(now_unix_secs) > MAX_FUTURE_ISSUED_AT_SKEW_SECS {
        return Err(GatewayCommandError::NotYetValid);
    }
    if now_unix_secs >= payload.expires_at {
        return Err(GatewayCommandError::Expired);
    }

    match &payload.action {
        PeerAction::AddPeer {
            public_key,
            ipv4_address,
            ipv6_address,
        } => {
            validate_public_key(public_key)?;
            validate_ipv4_host_route(ipv4_address)?;
            validate_ipv6_host_route(ipv6_address)?;
        }
        PeerAction::RemovePeer { public_key } => validate_public_key(public_key)?,
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn validate_public_key(value: &str) -> Result<(), GatewayCommandError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| GatewayCommandError::InvalidPublicKey)?;
    if decoded.len() != 32
        || decoded.iter().all(|byte| *byte == 0)
        || STANDARD.encode(&decoded) != value
    {
        return Err(GatewayCommandError::InvalidPublicKey);
    }
    Ok(())
}

fn validate_ipv4_host_route(value: &str) -> Result<(), GatewayCommandError> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or(GatewayCommandError::InvalidIpv4Address)?;
    let parsed: Ipv4Addr = address
        .parse()
        .map_err(|_| GatewayCommandError::InvalidIpv4Address)?;
    if prefix != "32"
        || parsed.to_string() != address
        || parsed.is_unspecified()
        || parsed.is_multicast()
        || parsed.is_loopback()
        || parsed == Ipv4Addr::BROADCAST
    {
        return Err(GatewayCommandError::InvalidIpv4Address);
    }
    Ok(())
}

fn validate_ipv6_host_route(value: &str) -> Result<(), GatewayCommandError> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or(GatewayCommandError::InvalidIpv6Address)?;
    let parsed: Ipv6Addr = address
        .parse()
        .map_err(|_| GatewayCommandError::InvalidIpv6Address)?;
    if prefix != "128"
        || parsed.to_string() != address
        || parsed.is_unspecified()
        || parsed.is_multicast()
        || parsed.is_loopback()
    {
        return Err(GatewayCommandError::InvalidIpv6Address);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_payload() -> GatewayCommandPayload {
        GatewayCommandPayload {
            schema_version: GATEWAY_COMMAND_SCHEMA_VERSION,
            command_id: "0123456789abcdef0123456789abcdef".into(),
            sequence: 1,
            gateway_id: "gateway-east".into(),
            issued_at: 1000,
            expires_at: 1500,
            action: PeerAction::AddPeer {
                public_key: STANDARD.encode([3_u8; 32]),
                ipv4_address: "10.8.0.2/32".into(),
                ipv6_address: "fd00:8::2/128".into(),
            },
        }
    }

    #[test]
    fn signs_and_verifies_gateway_peer_command() {
        let key = SigningKey::from_bytes(&[8_u8; 32]);
        let envelope = sign_command(&valid_payload(), &key, 1200).unwrap();
        let verified = VerifiedGatewayCommand::verify(
            &envelope,
            key.verifying_key().as_bytes(),
            1200,
            1,
            "gateway-east",
        )
        .unwrap();
        assert_eq!(verified.command_id(), "0123456789abcdef0123456789abcdef");
        assert_eq!(verified.gateway_id(), "gateway-east");
    }

    #[test]
    fn rejects_command_for_another_gateway() {
        let key = SigningKey::from_bytes(&[8_u8; 32]);
        let envelope = sign_command(&valid_payload(), &key, 1200).unwrap();
        assert_eq!(
            VerifiedGatewayCommand::verify(
                &envelope,
                key.verifying_key().as_bytes(),
                1200,
                1,
                "gateway-west",
            ),
            Err(GatewayCommandError::WrongGateway)
        );
    }

    #[test]
    fn rejects_expired_command() {
        let key = SigningKey::from_bytes(&[8_u8; 32]);
        let envelope = sign_command(&valid_payload(), &key, 1200).unwrap();
        assert_eq!(
            VerifiedGatewayCommand::verify(
                &envelope,
                key.verifying_key().as_bytes(),
                1500,
                1,
                "gateway-east",
            ),
            Err(GatewayCommandError::Expired)
        );
    }

    #[test]
    fn rejects_invalid_client_addresses() {
        let key = SigningKey::from_bytes(&[8_u8; 32]);
        let mut payload = valid_payload();
        payload.action = PeerAction::AddPeer {
            public_key: STANDARD.encode([3_u8; 32]),
            ipv4_address: "0.0.0.0/32".into(),
            ipv6_address: "fd00:8::2/128".into(),
        };
        assert_eq!(
            sign_command(&payload, &key, 1200),
            Err(GatewayCommandError::InvalidIpv4Address)
        );
    }
}
