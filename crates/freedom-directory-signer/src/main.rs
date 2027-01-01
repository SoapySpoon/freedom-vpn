#![forbid(unsafe_code)]

//! Offline signing tool for gateway-directory snapshots.
//!
//! The signing key must remain offline and must never be installed on client
//! devices or public gateway hosts. The tool signs the exact payload bytes so
//! the client verifier can authenticate the original serialized document.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use freedom_config::{ClientConfig, DnsMode};
use freedom_directory::{
    DirectoryPayload, DIRECTORY_SCHEMA_VERSION, MAX_DIRECTORY_LIFETIME_SECS,
    MAX_FUTURE_ISSUED_AT_SKEW_SECS, MAX_PAYLOAD_BYTES,
};
use serde::Serialize;
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SIGNING_CONTEXT: &[u8] = b"FREEDOM VPN gateway directory v1\0";
const MAX_KEY_FILE_BYTES: u64 = 32;

#[derive(Serialize)]
struct SignedEnvelope {
    payload: String,
    signature: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("freedom-directory-sign: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.len() != 2 {
        return Err(
            "usage: freedom-directory-sign <payload.json> <offline-signing-key.raw>".into(),
        );
    }

    let payload_path = Path::new(&arguments[0]);
    let key_path = Path::new(&arguments[1]);

    let metadata = std::fs::metadata(key_path)?;
    if metadata.len() != MAX_KEY_FILE_BYTES {
        return Err("offline signing key file must contain exactly 32 raw bytes".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                "offline signing key file permissions must deny group and other access".into(),
            );
        }
    }

    let mut key_file = File::open(key_path)?;
    let mut key_bytes = Zeroizing::new([0_u8; 32]);
    key_file.read_exact(&mut *key_bytes)?;
    let signing_key = SigningKey::from_bytes(&*key_bytes);

    let payload_bytes = std::fs::read(payload_path)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err("directory payload is empty or exceeds the configured size limit".into());
    }

    let payload: DirectoryPayload = serde_json::from_slice(&payload_bytes)?;
    validate_payload(&payload, unix_time_now()?)?;

    let mut signed_message = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
    signed_message.extend_from_slice(SIGNING_CONTEXT);
    signed_message.extend_from_slice(&payload_bytes);
    let signature = signing_key.sign(&signed_message);

    let envelope = SignedEnvelope {
        payload: STANDARD.encode(&payload_bytes),
        signature: STANDARD.encode(signature.to_bytes()),
    };
    let encoded = serde_json::to_vec(&envelope)?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&encoded)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

fn validate_payload(
    payload: &DirectoryPayload,
    now: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if payload.schema_version != DIRECTORY_SCHEMA_VERSION {
        return Err("unsupported gateway-directory schema version".into());
    }
    if payload.sequence == 0 {
        return Err("directory sequence must be greater than zero".into());
    }
    if payload.expires_at <= payload.issued_at {
        return Err("directory expiry must be after its issue time".into());
    }
    if payload.expires_at - payload.issued_at > MAX_DIRECTORY_LIFETIME_SECS {
        return Err("directory lifetime exceeds the configured maximum".into());
    }
    if payload.issued_at.saturating_sub(now) > MAX_FUTURE_ISSUED_AT_SKEW_SECS {
        return Err("directory issue time is too far in the future".into());
    }
    if now >= payload.expires_at {
        return Err("directory is already expired".into());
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
    config.validate()?;
    Ok(())
}

fn unix_time_now() -> Result<u64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
