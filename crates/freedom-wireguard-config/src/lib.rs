#![forbid(unsafe_code)]

//! Generate a minimal full-tunnel WireGuard configuration from validated
//! gateway configuration and locally held private-key material.
//!
//! This crate does not implement WireGuard cryptography or start a tunnel.
//! The returned configuration contains a private key and must be kept in
//! zeroizing memory and passed directly to protected DPAPI storage.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use freedom_config::{ClientConfig, ConfigError};
use freedom_secrets::PrivateKey;
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

pub const DEFAULT_MTU: u16 = 1420;
pub const MINIMUM_MTU: u16 = 1280;
pub const MAXIMUM_MTU: u16 = 9000;
pub const MAX_INTERFACE_ADDRESSES: usize = 8;
const FULL_TUNNEL_ALLOWED_IPS: &str = "0.0.0.0/0, ::/0";
const PERSISTENT_KEEPALIVE_SECS: u16 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireGuardConfigError {
    InvalidClientConfiguration(ConfigError),
    GatewayNotFound,
    InvalidGatewayNetwork,
    InvalidInterfaceAddress(String),
    DuplicateInterfaceAddress(String),
    TooManyInterfaceAddresses,
    MissingIpv4Address,
    MissingIpv6Address,
    InvalidMtu(u16),
}

pub struct WireGuardConfig {
    text: Zeroizing<String>,
}

impl fmt::Debug for WireGuardConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WireGuardConfig([REDACTED])")
    }
}

impl WireGuardConfig {
    /// Access the configuration bytes for immediate encryption by the
    /// protected Windows storage layer. Do not log or persist plaintext.
    pub fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

/// Build a full-tunnel configuration from already validated client settings.
/// Both IPv4 and IPv6 interface addresses are required so the resulting
/// tunnel can carry both address families rather than silently bypass IPv6.
pub fn generate(
    client: &ClientConfig,
    gateway_id: &str,
    private_key: &PrivateKey,
    interface_addresses: &[String],
    mtu: u16,
) -> Result<WireGuardConfig, WireGuardConfigError> {
    client
        .validate()
        .map_err(WireGuardConfigError::InvalidClientConfiguration)?;

    let gateway = client
        .gateways
        .iter()
        .find(|gateway| gateway.id == gateway_id)
        .ok_or(WireGuardConfigError::GatewayNotFound)?;

    if !(MINIMUM_MTU..=MAXIMUM_MTU).contains(&mtu) {
        return Err(WireGuardConfigError::InvalidMtu(mtu));
    }

    let (has_ipv4, has_ipv6) = validate_interface_addresses(interface_addresses, gateway)?;
    if !has_ipv4 {
        return Err(WireGuardConfigError::MissingIpv4Address);
    }
    if !has_ipv6 {
        return Err(WireGuardConfigError::MissingIpv6Address);
    }

    let text = private_key.with_bytes(|bytes| {
        let encoded_key = Zeroizing::new(STANDARD.encode(bytes));
        let mut output = Zeroizing::new(String::new());

        output.push_str("[Interface]\nPrivateKey = ");
        output.push_str(&encoded_key);
        output.push_str("\nAddress = ");
        output.push_str(&interface_addresses.join(", "));
        output.push_str("\nDNS = ");
        output.push_str(&client.dns_servers.join(", "));
        output.push_str(&format!("\nMTU = {mtu}\n\n[Peer]\nPublicKey = "));
        output.push_str(&gateway.public_key);
        output.push_str("\nAllowedIPs = ");
        output.push_str(FULL_TUNNEL_ALLOWED_IPS);
        output.push_str("\nEndpoint = ");
        output.push_str(&gateway.endpoint);
        output.push_str(&format!(
            "\nPersistentKeepalive = {PERSISTENT_KEEPALIVE_SECS}\n"
        ));

        WireGuardConfig { text: output }
    });

    Ok(text)
}

fn validate_interface_addresses(
    addresses: &[String],
    gateway: &freedom_config::Gateway,
) -> Result<(bool, bool), WireGuardConfigError> {
    if addresses.is_empty() {
        return Err(WireGuardConfigError::MissingIpv4Address);
    }
    if addresses.len() > MAX_INTERFACE_ADDRESSES {
        return Err(WireGuardConfigError::TooManyInterfaceAddresses);
    }

    let ipv4_network: Ipv4Net = gateway
        .client_ipv4_network
        .parse()
        .map_err(|_| WireGuardConfigError::InvalidGatewayNetwork)?;
    let ipv6_network: Ipv6Net = gateway
        .client_ipv6_prefix
        .parse()
        .map_err(|_| WireGuardConfigError::GatewayNotFound)?;
    let server_ipv4: Ipv4Addr = gateway
        .server_ipv4_address
        .parse()
        .map_err(|_| WireGuardConfigError::GatewayNotFound)?;
    let server_ipv6: Ipv6Addr = gateway
        .server_ipv6_address
        .parse()
        .map_err(|_| WireGuardConfigError::GatewayNotFound)?;

    let mut seen = HashSet::with_capacity(addresses.len());
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;

    for address in addresses {
        let (ip_text, prefix_text) = address
            .split_once('/')
            .ok_or_else(|| WireGuardConfigError::InvalidInterfaceAddress(address.clone()))?;
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| WireGuardConfigError::InvalidInterfaceAddress(address.clone()))?;
        let prefix: u8 = prefix_text
            .parse()
            .map_err(|_| WireGuardConfigError::InvalidInterfaceAddress(address.clone()))?;

        if ip.to_string() != ip_text || prefix.to_string() != prefix_text {
            return Err(WireGuardConfigError::InvalidInterfaceAddress(
                address.clone(),
            ));
        }
        if !seen.insert(ip) {
            return Err(WireGuardConfigError::DuplicateInterfaceAddress(
                address.clone(),
            ));
        }

        match ip {
            IpAddr::V4(value) => {
                if prefix != 32
                    || !ipv4_network.contains(&value)
                    || value == ipv4_network.network()
                    || value == ipv4_network.broadcast()
                    || value == server_ipv4
                    || value.is_unspecified()
                    || value.is_multicast()
                    || value.is_loopback()
                {
                    return Err(WireGuardConfigError::InvalidInterfaceAddress(
                        address.clone(),
                    ));
                }
                has_ipv4 = true;
            }
            IpAddr::V6(value) => {
                if prefix != 128
                    || !ipv6_network.contains(&value)
                    || value == ipv6_network.network()
                    || value == server_ipv6
                    || value.is_unspecified()
                    || value.is_multicast()
                    || value.is_loopback()
                {
                    return Err(WireGuardConfigError::InvalidInterfaceAddress(
                        address.clone(),
                    ));
                }
                has_ipv6 = true;
            }
        }
    }

    Ok((has_ipv4, has_ipv6))
}

#[cfg(test)]
mod tests {
    use super::*;
    use freedom_config::ClientConfig;

    const VALID_CONFIG: &str = r#"{
        "schema_version": 2,
        "default_gateway": "gateway-east",
        "dns_mode": "tunnel_only",
        "dns_servers": ["10.8.0.1", "fd00:8::1"],
        "gateways": [{
            "id": "gateway-east",
            "name": "Example gateway",
            "endpoint": "198.51.100.20:51820",
            "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "client_ipv4_network": "10.8.0.0/24",
            "client_ipv6_prefix": "fd00:8::/64",
            "server_ipv4_address": "10.8.0.1",
            "server_ipv6_address": "fd00:8::1"
        }]
    }"#;

    fn config() -> ClientConfig {
        ClientConfig::parse(VALID_CONFIG).unwrap()
    }

    fn private_key() -> PrivateKey {
        PrivateKey::from_base64("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=").unwrap()
    }

    fn addresses() -> Vec<String> {
        vec!["10.8.0.2/32".into(), "fd00:8::2/128".into()]
    }

    #[test]
    fn generates_full_tunnel_configuration() {
        let generated = generate(
            &config(),
            "gateway-east",
            &private_key(),
            &addresses(),
            DEFAULT_MTU,
        )
        .unwrap();
        let text = std::str::from_utf8(generated.as_bytes()).unwrap();

        assert!(text.contains("[Interface]"));
        assert!(text.contains("Address = 10.8.0.2/32, fd00:8::2/128"));
        assert!(text.contains("DNS = 10.8.0.1, fd00:8::1"));
        assert!(text.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(text.contains("Endpoint = 198.51.100.20:51820"));
        assert!(text.contains("PersistentKeepalive = 25"));
    }

    #[test]
    fn rejects_missing_ipv6_interface_address() {
        let only_ipv4 = vec!["10.8.0.2/32".into()];
        assert_eq!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &only_ipv4,
                DEFAULT_MTU
            )
            .unwrap_err(),
            WireGuardConfigError::MissingIpv6Address
        );
    }

    #[test]
    fn rejects_missing_ipv4_interface_address() {
        let only_ipv6 = vec!["fd00:8::2/128".into()];
        assert_eq!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &only_ipv6,
                DEFAULT_MTU
            )
            .unwrap_err(),
            WireGuardConfigError::MissingIpv4Address
        );
    }

    #[test]
    fn rejects_too_many_interface_addresses() {
        let too_many = (0..=MAX_INTERFACE_ADDRESSES)
            .map(|index| format!("10.8.0.{}/32", index + 1))
            .collect::<Vec<_>>();
        assert_eq!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &too_many,
                DEFAULT_MTU
            )
            .unwrap_err(),
            WireGuardConfigError::TooManyInterfaceAddresses
        );
    }

    #[test]
    fn rejects_invalid_interface_prefix() {
        let invalid = vec!["10.8.0.2/33".into(), "fd00:8::2/128".into()];
        assert!(matches!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &invalid,
                DEFAULT_MTU
            ),
            Err(WireGuardConfigError::InvalidInterfaceAddress(_))
        ));
    }

    #[test]
    fn rejects_interface_addresses_outside_gateway_subnets() {
        let outside = vec!["10.9.0.2/32".into(), "fd00:8::2/128".into()];
        assert!(matches!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &outside,
                DEFAULT_MTU
            ),
            Err(WireGuardConfigError::InvalidInterfaceAddress(_))
        ));
    }

    #[test]
    fn rejects_gateway_resolver_as_client_interface_address() {
        let server_address = vec!["10.8.0.1/32".into(), "fd00:8::2/128".into()];
        assert!(matches!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &server_address,
                DEFAULT_MTU
            ),
            Err(WireGuardConfigError::InvalidInterfaceAddress(_))
        ));
    }

    #[test]
    fn rejects_duplicate_interface_addresses() {
        let duplicate = vec![
            "10.8.0.2/32".into(),
            "10.8.0.2/32".into(),
            "fd00:8::2/128".into(),
        ];
        assert!(matches!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &duplicate,
                DEFAULT_MTU
            ),
            Err(WireGuardConfigError::DuplicateInterfaceAddress(_))
        ));
    }

    #[test]
    fn rejects_out_of_range_mtu() {
        assert_eq!(
            generate(
                &config(),
                "gateway-east",
                &private_key(),
                &addresses(),
                1200
            )
            .unwrap_err(),
            WireGuardConfigError::InvalidMtu(1200)
        );
    }

    #[test]
    fn rejects_unknown_gateway() {
        assert_eq!(
            generate(
                &config(),
                "unknown",
                &private_key(),
                &addresses(),
                DEFAULT_MTU
            )
            .unwrap_err(),
            WireGuardConfigError::GatewayNotFound
        );
    }

    #[test]
    fn generated_config_debug_output_is_redacted() {
        let generated = generate(
            &config(),
            "gateway-east",
            &private_key(),
            &addresses(),
            DEFAULT_MTU,
        )
        .unwrap();
        let debug = format!("{generated:?}");
        assert_eq!(debug, "WireGuardConfig([REDACTED])");
        assert!(!debug.contains("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="));
    }
}
