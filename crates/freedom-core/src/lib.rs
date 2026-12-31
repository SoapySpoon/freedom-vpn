//! Foundational, platform-independent state model for FREEDOM VPN.
//!
//! This crate does not create tunnels, alter routes, configure DNS, or install
//! firewall rules. Those privileged operations belong in a separately reviewed
//! Windows networking service.

#![forbid(unsafe_code)]

/// Connection states exposed to the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Verifying,
    Protected,
    Blocked,
    Degraded,
}

/// Reasons the application must not claim that the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    TunnelUnavailable,
    RouteVerificationFailed,
    DnsVerificationFailed,
    Ipv6LeakDetected,
    FirewallVerificationFailed,
    GatewayIdentityUntrusted,
}

/// A security result from the future platform verification service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub tunnel_established: bool,
    pub routes_verified: bool,
    pub dns_verified: bool,
    pub ipv6_protected: bool,
    pub firewall_verified: bool,
    pub gateway_identity_verified: bool,
}

impl Verification {
    /// Returns true only when every required protection check succeeds.
    pub const fn is_fully_verified(self) -> bool {
        self.tunnel_established
            && self.routes_verified
            && self.dns_verified
            && self.ipv6_protected
            && self.firewall_verified
            && self.gateway_identity_verified
    }

    /// Returns the first failed check, in security-priority order.
    pub const fn first_failure(self) -> Option<BlockReason> {
        if !self.tunnel_established {
            Some(BlockReason::TunnelUnavailable)
        } else if !self.firewall_verified {
            Some(BlockReason::FirewallVerificationFailed)
        } else if !self.routes_verified {
            Some(BlockReason::RouteVerificationFailed)
        } else if !self.dns_verified {
            Some(BlockReason::DnsVerificationFailed)
        } else if !self.ipv6_protected {
            Some(BlockReason::Ipv6LeakDetected)
        } else if !self.gateway_identity_verified {
            Some(BlockReason::GatewayIdentityUntrusted)
        } else {
            None
        }
    }
}

/// A deliberately conservative state decision.
///
/// The UI may show `Protected` only after all checks pass. Otherwise the
/// decision is `Blocked`; this model does not implement packet filtering.
pub const fn state_after_verification(result: Verification) -> ConnectionState {
    if result.is_fully_verified() {
        ConnectionState::Protected
    } else {
        ConnectionState::Blocked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_OK: Verification = Verification {
        tunnel_established: true,
        routes_verified: true,
        dns_verified: true,
        ipv6_protected: true,
        firewall_verified: true,
        gateway_identity_verified: true,
    };

    #[test]
    fn protected_requires_every_check() {
        assert_eq!(state_after_verification(ALL_OK), ConnectionState::Protected);
    }

    #[test]
    fn failed_firewall_check_blocks_protected_state() {
        let result = Verification {
            firewall_verified: false,
            ..ALL_OK
        };

        assert_eq!(state_after_verification(result), ConnectionState::Blocked);
        assert_eq!(
            result.first_failure(),
            Some(BlockReason::FirewallVerificationFailed)
        );
    }

    #[test]
    fn failed_ipv6_check_blocks_protected_state() {
        let result = Verification {
            ipv6_protected: false,
            ..ALL_OK
        };

        assert_eq!(state_after_verification(result), ConnectionState::Blocked);
        assert_eq!(result.first_failure(), Some(BlockReason::Ipv6LeakDetected));
    }
}
