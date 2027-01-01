#![forbid(unsafe_code)]

//! Strict parsing and validation for untrusted FREEDOM VPN configuration.
//!
//! Endpoints and tunnel networks are IP literals in the current schema.
//! This deliberately avoids implicit DNS lookups while loading configuration.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_GATEWAYS: usize = 256;
pub const MAX_DNS_SERVERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    TunnelOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub id: String,
    pub name: String,
    /// IP literal and port, e.g. "198.51.100.10:51820".
    pub endpoint: String,
    /// Standard Base64 encoding of a 32-byte WireGuard public key.
    pub public_key: String,
    /// Canonical IPv4 subnet used to allocate client tunnel addresses.
    pub client_ipv4_network: String,
    /// Canonical IPv6 prefix used to allocate client tunnel addresses.
    pub client_ipv6_prefix: String,
    /// Gateway DNS resolver address on the IPv4 tunnel network.
    pub server_ipv4_address: String,
    /// Gateway DNS resolver address on the IPv6 tunnel network.
    pub server_ipv6_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub schema_version: u32,
    pub default_gateway: String,
    pub dns_mode: DnsMode,
    pub dns_servers: Vec<String>,
    pub gateways: Vec<Gateway>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Json(String),
    ConfigTooLarge,
    UnsupportedSchemaVersion(u32),
    NoGateways,
    TooManyGateways,
    NoDnsServers,
    InvalidIdentifier(String),
    DuplicateGatewayId(String),
    InvalidGatewayName(String),
    InvalidEndpoint(String),
    InvalidPublicKey(String),
    DefaultGatewayMissing(String),
    InvalidDnsServer(String),
    TooManyDnsServers,
    InvalidClientSubnet(String),
    InvalidServerAddress(String),
    OverlappingGatewaySubnet(String),
}

impl ClientConfig {
    /// Parse and validate configuration received from disk or another
    /// untrusted source. Unknown JSON fields are rejected by the schema.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::ConfigTooLarge);
        }
        let config: Self =
            serde_json::from_str(input).map_err(|error| ConfigError::Json(error.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate semantic constraints after deserialization.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion(self.schema_version));
        }
        if self.gateways.is_empty() {
            return Err(ConfigError::NoGateways);
        }
        if self.gateways.len() > MAX_GATEWAYS {
            return Err(ConfigError::TooManyGateways);
        }
        if self.dns_servers.is_empty() {
            return Err(ConfigError::NoDnsServers);
        }
        if self.dns_servers.len() > MAX_DNS_SERVERS {
            return Err(ConfigError::TooManyDnsServers);
        }

        let mut ids = HashSet::with_capacity(self.gateways.len());
        let mut ipv4_networks: Vec<Ipv4Net> = Vec::with_capacity(self.gateways.len());
        let mut ipv6_networks: Vec<Ipv6Net> = Vec::with_capacity(self.gateways.len());

        for gateway in &self.gateways {
            if !valid_identifier(&gateway.id) {
                return Err(ConfigError::InvalidIdentifier(gateway.id.clone()));
            }
            if !ids.insert(gateway.id.as_str()) {
                return Err(ConfigError::DuplicateGatewayId(gateway.id.clone()));
            }
            if gateway.name.trim().is_empty() || gateway.name.len() > 80 {
                return Err(ConfigError::InvalidGatewayName(gateway.id.clone()));
            }
            if validate_endpoint(&gateway.endpoint).is_none() {
                return Err(ConfigError::InvalidEndpoint(gateway.id.clone()));
            }
            if !validate_public_key(&gateway.public_key) {
                return Err(ConfigError::InvalidPublicKey(gateway.id.clone()));
            }

            let ipv4_network = match gateway.client_ipv4_network.parse::<IpNet>() {
                Ok(IpNet::V4(network)) if network.to_string() == gateway.client_ipv4_network => {
                    network
                }
                _ => return Err(ConfigError::InvalidClientSubnet(gateway.id.clone())),
            };
            let ipv6_network = match gateway.client_ipv6_prefix.parse::<IpNet>() {
                Ok(IpNet::V6(network)) if network.to_string() == gateway.client_ipv6_prefix => {
                    network
                }
                _ => return Err(ConfigError::InvalidClientSubnet(gateway.id.clone())),
            };
            if !(16..=30).contains(&ipv4_network.prefix_len())
                || !(48..=120).contains(&ipv6_network.prefix_len())
            {
                return Err(ConfigError::InvalidClientSubnet(gateway.id.clone()));
            }
            let server_ipv4: Ipv4Addr = gateway
                .server_ipv4_address
                .parse()
                .map_err(|_| ConfigError::InvalidServerAddress(gateway.id.clone()))?;
            let server_ipv6: Ipv6Addr = gateway
                .server_ipv6_address
                .parse()
                .map_err(|_| ConfigError::InvalidServerAddress(gateway.id.clone()))?;

            if server_ipv4.to_string() != gateway.server_ipv4_address
                || server_ipv6.to_string() != gateway.server_ipv6_address
                || !ipv4_network.contains(&server_ipv4)
                || server_ipv4 == ipv4_network.network()
                || server_ipv4 == ipv4_network.broadcast()
                || server_ipv4.is_unspecified()
                || server_ipv4.is_multicast()
                || server_ipv4.is_loopback()
                || !ipv6_network.contains(&server_ipv6)
                || server_ipv6 == ipv6_network.network()
                || server_ipv6.is_unspecified()
                || server_ipv6.is_multicast()
                || server_ipv6.is_loopback()
            {
                return Err(ConfigError::InvalidServerAddress(gateway.id.clone()));
            }

            if ipv4_networks.iter().any(|network| {
                network.contains(&ipv4_network.network())
                    || ipv4_network.contains(&network.network())
            }) || ipv6_networks.iter().any(|network| {
                network.contains(&ipv6_network.network())
                    || ipv6_network.contains(&network.network())
            }) {
                return Err(ConfigError::OverlappingGatewaySubnet(gateway.id.clone()));
            }
            ipv4_networks.push(ipv4_network);
            ipv6_networks.push(ipv6_network);
        }

        let default_gateway = self
            .gateways
            .iter()
            .find(|gateway| gateway.id == self.default_gateway)
            .ok_or_else(|| ConfigError::DefaultGatewayMissing(self.default_gateway.clone()))?;
        let allowed_dns = [
            default_gateway.server_ipv4_address.as_str(),
            default_gateway.server_ipv6_address.as_str(),
        ];
        for server in &self.dns_servers {
            if validate_dns_server(server).is_none() || !allowed_dns.contains(&server.as_str()) {
                return Err(ConfigError::InvalidDnsServer(server.clone()));
            }
        }

        Ok(())
    }

    pub fn default_gateway(&self) -> Option<&Gateway> {
        self.gateways
            .iter()
            .find(|gateway| gateway.id == self.default_gateway)
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn validate_endpoint(value: &str) -> Option<SocketAddr> {
    let address: SocketAddr = value.parse().ok()?;
    if address.to_string() != value
        || address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
        || address.ip().is_loopback()
    {
        return None;
    }
    Some(address)
}

fn validate_public_key(value: &str) -> bool {
    let Ok(decoded) = STANDARD.decode(value) else {
        return false;
    };
    decoded.len() == 32
        && STANDARD.encode(&decoded) == value
        && decoded.iter().any(|byte| *byte != 0)
}

fn validate_dns_server(value: &str) -> Option<IpAddr> {
    let address: IpAddr = value.parse().ok()?;
    if address.to_string() != value
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_loopback()
    {
        return None;
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"{
        "schema_version": 2,
        "default_gateway": "test-gateway",
        "dns_mode": "tunnel_only",
        "dns_servers": ["10.8.0.1", "fd00:8::1"],
        "gateways": [{
            "id": "test-gateway",
            "name": "Test Gateway",
            "endpoint": "198.51.100.10:51820",
            "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "client_ipv4_network": "10.8.0.0/24",
            "client_ipv6_prefix": "fd00:8::/64",
            "server_ipv4_address": "10.8.0.1",
            "server_ipv6_address": "fd00:8::1"
        }]
    }"#;

    #[test]
    fn parses_valid_configuration() {
        let config = ClientConfig::parse(VALID).expect("valid configuration");
        assert_eq!(config.default_gateway().unwrap().id, "test-gateway");
    }

    #[test]
    fn rejects_missing_dns_servers() {
        let input = VALID.replace(
            "\"dns_servers\": [\"10.8.0.1\", \"fd00:8::1\"],",
            "\"dns_servers\": [],",
        );
        assert_eq!(ClientConfig::parse(&input), Err(ConfigError::NoDnsServers));
    }

    #[test]
    fn rejects_oversized_configuration_before_parsing() {
        let oversized = " ".repeat(MAX_CONFIG_BYTES + 1);
        assert_eq!(
            ClientConfig::parse(&oversized),
            Err(ConfigError::ConfigTooLarge)
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let input = VALID.replace(
            "\"schema_version\": 2,",
            "\"schema_version\": 2, \"unexpected\": true,",
        );
        assert!(matches!(
            ClientConfig::parse(&input),
            Err(ConfigError::Json(_))
        ));
    }

    #[test]
    fn rejects_unsupported_schema() {
        let input = VALID.replace("\"schema_version\": 2", "\"schema_version\": 99");
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::UnsupportedSchemaVersion(99))
        );
    }

    #[test]
    fn rejects_duplicate_gateway_ids() {
        let input = VALID.replace(
            "\"gateways\": [{",
            "\"gateways\": [{\"id\": \"test-gateway\", \"name\": \"Duplicate\", \"endpoint\": \"198.51.100.11:51820\", \"public_key\": \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\", \"client_ipv4_network\": \"10.9.0.0/24\", \"client_ipv6_prefix\": \"fd00:9::/64\", \"server_ipv4_address\": \"10.9.0.1\", \"server_ipv6_address\": \"fd00:9::1\"}, {"
        );
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::DuplicateGatewayId("test-gateway".into()))
        );
    }

    #[test]
    fn rejects_missing_default_gateway() {
        let input = VALID.replace(
            "\"default_gateway\": \"test-gateway\"",
            "\"default_gateway\": \"missing-gateway\"",
        );
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::DefaultGatewayMissing("missing-gateway".into()))
        );
    }

    #[test]
    fn rejects_invalid_gateway_identifier() {
        let input = VALID.replace("test-gateway", "../gateway");
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::InvalidIdentifier("../gateway".into()))
        );
    }

    #[test]
    fn rejects_loopback_dns_server() {
        let input = VALID.replacen(r#""10.8.0.1""#, r#""127.0.0.1""#, 1);
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::InvalidDnsServer("127.0.0.1".into()))
        );
    }

    #[test]
    fn rejects_multicast_dns_server() {
        let input = VALID.replacen(r#""10.8.0.1""#, r#""224.0.0.1""#, 1);
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::InvalidDnsServer("224.0.0.1".into()))
        );
    }

    #[test]
    fn rejects_domain_endpoints_to_avoid_implicit_dns() {
        assert!(validate_endpoint("vpn.example.com:51820").is_none());
    }

    #[test]
    fn rejects_zero_port_and_unspecified_address() {
        assert!(validate_endpoint("198.51.100.10:0").is_none());
        assert!(validate_endpoint("0.0.0.0:51820").is_none());
    }

    #[test]
    fn rejects_invalid_or_zero_public_keys() {
        assert!(!validate_public_key("not-base64"));
        assert!(!validate_public_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
    }

    #[test]
    fn rejects_dns_server_outside_selected_gateway() {
        let input = VALID.replace(
            "\"dns_servers\": [\"10.8.0.1\", \"fd00:8::1\"]",
            "\"dns_servers\": [\"1.1.1.1\"]",
        );
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::InvalidDnsServer("1.1.1.1".into()))
        );
    }

    #[test]
    fn rejects_gateway_server_address_outside_its_subnet() {
        let input = VALID.replace(
            "\"server_ipv4_address\": \"10.8.0.1\"",
            "\"server_ipv4_address\": \"10.9.0.1\"",
        );
        assert_eq!(
            ClientConfig::parse(&input),
            Err(ConfigError::InvalidServerAddress("test-gateway".into()))
        );
    }

    #[test]
    fn rejects_overlapping_gateway_subnets() {
        let second = VALID.replace(
            "\"gateways\": [{",
            "\"gateways\": [{\"id\": \"gateway-two\", \"name\": \"Gateway Two\", \"endpoint\": \"198.51.100.11:51820\", \"public_key\": \"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\", \"client_ipv4_network\": \"10.8.0.0/24\", \"client_ipv6_prefix\": \"fd00:8::/64\", \"server_ipv4_address\": \"10.8.0.2\", \"server_ipv6_address\": \"fd00:8::2\"}, {"
        );
        assert_eq!(
            ClientConfig::parse(&second),
            Err(ConfigError::OverlappingGatewaySubnet("test-gateway".into()))
        );
    }

    #[test]
    fn rejects_unspecified_dns_server() {
        assert!(validate_dns_server("0.0.0.0").is_none());
    }
}
