#![forbid(unsafe_code)]

//! HTTPS client for registration, signed directory retrieval, lease polling,
//! and revocation. Registration bearer tokens are held in zeroizing memory
//! and must be persisted by the caller using the platform's protected store.

use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use zeroize::Zeroizing;

pub const MAX_DIRECTORY_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = 32 * 1024;
const MAX_SMALL_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlClientError {
    InvalidBaseUrl,
    Network,
    ServerRejected,
    InvalidResponse,
    ProofOfWorkFailed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeResponse {
    challenge_id: String,
    nonce: String,
    difficulty_bits: u8,
    expires_at: u64,
}

#[derive(Serialize)]
struct RegistrationRequest<'a> {
    challenge_id: &'a str,
    solution: &'a str,
    gateway_id: &'a str,
    client_public_key: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationResponse {
    status: String,
    gateway_id: String,
    client_public_key: String,
    client_ipv4_address: String,
    client_ipv6_address: String,
    registration_token: String,
    poll_after_secs: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseResponse {
    envelope: String,
}

pub struct Registration {
    pub gateway_id: String,
    pub client_public_key: String,
    pub client_ipv4_address: String,
    pub client_ipv6_address: String,
    pub poll_after_secs: u32,
    registration_token: Zeroizing<String>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Registration")
            .field("gateway_id", &self.gateway_id)
            .field("client_public_key", &self.client_public_key)
            .field("client_ipv4_address", &self.client_ipv4_address)
            .field("client_ipv6_address", &self.client_ipv6_address)
            .field("poll_after_secs", &self.poll_after_secs)
            .field("registration_token", &"[REDACTED]")
            .finish()
    }
}

impl Registration {
    /// Expose the token only when handing it to the platform-protected store.
    pub fn registration_token(&self) -> &str {
        self.registration_token.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeasePoll {
    Pending { retry_after_secs: u32 },
    Ready { signed_envelope: String },
}

async fn read_limited_response(
    mut response: reqwest::Response,
    maximum_bytes: usize,
) -> Result<Vec<u8>, ControlClientError> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum_bytes as u64)
    {
        return Err(ControlClientError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ControlClientError::Network)?
    {
        if body.len().saturating_add(chunk.len()) > maximum_bytes {
            return Err(ControlClientError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(ControlClientError::InvalidResponse);
    }
    Ok(body)
}

#[derive(Clone)]
pub struct ControlPlaneClient {
    base_url: Url,
    http: Client,
}

impl ControlPlaneClient {
    pub fn new(base_url: &str) -> Result<Self, ControlClientError> {
        let base_url = Url::parse(base_url).map_err(|_| ControlClientError::InvalidBaseUrl)?;
        if base_url.scheme() != "https"
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(ControlClientError::InvalidBaseUrl);
        }
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .user_agent("FREEDOM-VPN/0.1")
            .build()
            .map_err(|_| ControlClientError::Network)?;
        Ok(Self { base_url, http })
    }

    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.base_url.as_str().trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    pub async fn fetch_signed_directory(&self) -> Result<String, ControlClientError> {
        let response = self
            .http
            .get(self.endpoint("/v1/directory"))
            .send()
            .await
            .map_err(|_| ControlClientError::Network)?;
        if response.status() != StatusCode::OK {
            return Err(ControlClientError::ServerRejected);
        }
        let bytes = read_limited_response(response, MAX_DIRECTORY_BYTES).await?;
        String::from_utf8(bytes).map_err(|_| ControlClientError::InvalidResponse)
    }

    pub async fn register_client(
        &self,
        gateway_id: &str,
        client_public_key: &str,
    ) -> Result<Registration, ControlClientError> {
        if !valid_identifier(gateway_id) || !valid_wireguard_public_key(client_public_key) {
            return Err(ControlClientError::InvalidResponse);
        }

        let challenge_response = self
            .http
            .get(self.endpoint("/v1/challenges"))
            .send()
            .await
            .map_err(|_| ControlClientError::Network)?
            .error_for_status()
            .map_err(|_| ControlClientError::ServerRejected)?;
        let challenge_bytes =
            read_limited_response(challenge_response, MAX_SMALL_RESPONSE_BYTES).await?;
        let challenge: ChallengeResponse = serde_json::from_slice(&challenge_bytes)
            .map_err(|_| ControlClientError::InvalidResponse)?;

        if challenge.challenge_id.len() != 32
            || challenge.expires_at <= unix_time_now()
            || !(12..=24).contains(&challenge.difficulty_bits)
        {
            return Err(ControlClientError::InvalidResponse);
        }

        let nonce =
            hex::decode(&challenge.nonce).map_err(|_| ControlClientError::InvalidResponse)?;
        let nonce: [u8; 32] = nonce
            .try_into()
            .map_err(|_| ControlClientError::InvalidResponse)?;
        let difficulty = challenge.difficulty_bits;
        let solution = tokio::task::spawn_blocking(move || solve_proof_of_work(&nonce, difficulty))
            .await
            .map_err(|_| ControlClientError::ProofOfWorkFailed)??;

        if unix_time_now() >= challenge.expires_at {
            return Err(ControlClientError::ProofOfWorkFailed);
        }

        let response = self
            .http
            .post(self.endpoint("/v1/register"))
            .json(&RegistrationRequest {
                challenge_id: &challenge.challenge_id,
                solution: &solution,
                gateway_id,
                client_public_key,
            })
            .send()
            .await
            .map_err(|_| ControlClientError::Network)?;
        if response.status() != StatusCode::OK {
            return Err(ControlClientError::ServerRejected);
        }
        let response_bytes = read_limited_response(response, MAX_SMALL_RESPONSE_BYTES).await?;
        let response: RegistrationResponse = serde_json::from_slice(&response_bytes)
            .map_err(|_| ControlClientError::InvalidResponse)?;
        if response.status != "pending"
            || response.gateway_id != gateway_id
            || response.client_public_key != client_public_key
            || response.poll_after_secs == 0
            || !valid_token(&response.registration_token)
            || !valid_ipv4(&response.client_ipv4_address)
            || !valid_ipv6(&response.client_ipv6_address)
        {
            return Err(ControlClientError::InvalidResponse);
        }

        Ok(Registration {
            gateway_id: response.gateway_id,
            client_public_key: response.client_public_key,
            client_ipv4_address: response.client_ipv4_address,
            client_ipv6_address: response.client_ipv6_address,
            poll_after_secs: response.poll_after_secs.min(60),
            registration_token: Zeroizing::new(response.registration_token),
        })
    }

    pub async fn poll_lease(
        &self,
        registration_token: &str,
    ) -> Result<LeasePoll, ControlClientError> {
        if !valid_token(registration_token) {
            return Err(ControlClientError::InvalidResponse);
        }
        let response = self
            .http
            .post(self.endpoint("/v1/lease"))
            .bearer_auth(registration_token)
            .send()
            .await
            .map_err(|_| ControlClientError::Network)?;
        if response.status() == StatusCode::ACCEPTED {
            return Ok(LeasePoll::Pending {
                retry_after_secs: 2,
            });
        }
        if response.status() != StatusCode::OK {
            return Err(ControlClientError::ServerRejected);
        }
        let response_bytes = read_limited_response(response, MAX_ENVELOPE_BYTES + 1024).await?;
        let response: LeaseResponse = serde_json::from_slice(&response_bytes)
            .map_err(|_| ControlClientError::InvalidResponse)?;
        if response.envelope.is_empty() || response.envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(ControlClientError::InvalidResponse);
        }
        Ok(LeasePoll::Ready {
            signed_envelope: response.envelope,
        })
    }

    pub async fn revoke(&self, registration_token: &str) -> Result<(), ControlClientError> {
        if !valid_token(registration_token) {
            return Err(ControlClientError::InvalidResponse);
        }
        let response = self
            .http
            .post(self.endpoint("/v1/revoke"))
            .bearer_auth(registration_token)
            .send()
            .await
            .map_err(|_| ControlClientError::Network)?;
        if response.status() == StatusCode::ACCEPTED || response.status() == StatusCode::NO_CONTENT
        {
            Ok(())
        } else {
            Err(ControlClientError::ServerRejected)
        }
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_wireguard_public_key(value: &str) -> bool {
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(value) else {
        return false;
    };
    decoded.len() == 32
        && decoded.iter().any(|byte| *byte != 0)
        && base64::engine::general_purpose::STANDARD.encode(decoded) == value
}

fn valid_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_ipv4(value: &str) -> bool {
    value.parse::<Ipv4Addr>().is_ok_and(|address| {
        address.to_string() == value
            && !address.is_unspecified()
            && !address.is_multicast()
            && !address.is_loopback()
    })
}

fn valid_ipv6(value: &str) -> bool {
    value.parse::<Ipv6Addr>().is_ok_and(|address| {
        address.to_string() == value
            && !address.is_unspecified()
            && !address.is_multicast()
            && !address.is_loopback()
    })
}

fn has_leading_zero_bits(hash: &[u8], difficulty_bits: u8) -> bool {
    let full_bytes = usize::from(difficulty_bits / 8);
    let remaining_bits = difficulty_bits % 8;
    if hash.iter().take(full_bytes).any(|byte| *byte != 0) {
        return false;
    }
    remaining_bits == 0
        || hash
            .get(full_bytes)
            .is_some_and(|byte| byte >> (8 - remaining_bits) == 0)
}

fn solve_proof_of_work(
    nonce: &[u8; 32],
    difficulty_bits: u8,
) -> Result<String, ControlClientError> {
    if !(12..=24).contains(&difficulty_bits) {
        return Err(ControlClientError::ProofOfWorkFailed);
    }
    for candidate in 0_u64..u64::MAX {
        let solution = candidate.to_string();
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(solution.as_bytes());
        if has_leading_zero_bits(&hasher.finalize(), difficulty_bits) {
            return Ok(solution);
        }
    }
    Err(ControlClientError::ProofOfWorkFailed)
}

fn unix_time_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_of_work_matches_server_algorithm() {
        let nonce = [7_u8; 32];
        let solution = solve_proof_of_work(&nonce, 12).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(solution.as_bytes());
        assert!(has_leading_zero_bits(&hasher.finalize(), 12));
    }

    #[test]
    fn rejects_non_https_control_plane_url() {
        assert!(matches!(
            ControlPlaneClient::new("http://localhost:8080"),
            Err(ControlClientError::InvalidBaseUrl)
        ));
    }

    #[test]
    fn rejects_registration_tokens_with_wrong_shape() {
        assert!(!valid_token("not-a-token"));
        assert!(!valid_token(&"A".repeat(64)));
    }
}
