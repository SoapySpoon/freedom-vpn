#![forbid(unsafe_code)]

//! Unprivileged Windows networking policy model.
//!
//! This crate does not call Windows APIs or modify system networking.
//! It models the order and verification conditions that a future
//! privileged networking service must enforce.

use freedom_config::{ClientConfig, ConfigError};
use freedom_protocol::ReportedState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    Starting,
    Verifying,
    RunningProtected,
    Blocking,
    FailedClosed,
}

impl From<ServiceState> for ReportedState {
    fn from(state: ServiceState) -> Self {
        match state {
            ServiceState::Stopped => Self::Disconnected,
            ServiceState::Starting => Self::Connecting,
            ServiceState::Verifying => Self::Verifying,
            ServiceState::RunningProtected => Self::Protected,
            ServiceState::Blocking => Self::Blocked,
            ServiceState::FailedClosed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    InvalidTransition {
        from: ServiceState,
        to: ServiceState,
    },
}

/// Pure lifecycle state machine. It does not perform any Windows operations.
/// A real service must only call completion methods after verifying the
/// corresponding operating-system operation succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceLifecycle {
    state: ServiceState,
}

impl Default for ServiceLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceLifecycle {
    pub const fn new() -> Self {
        Self {
            state: ServiceState::Stopped,
        }
    }

    pub const fn state(&self) -> ServiceState {
        self.state
    }

    pub fn request_connect(&mut self) -> Result<(), TransitionError> {
        match self.state {
            ServiceState::Stopped | ServiceState::FailedClosed => {
                self.state = ServiceState::Starting;
                Ok(())
            }
            current => Err(TransitionError::InvalidTransition {
                from: current,
                to: ServiceState::Starting,
            }),
        }
    }

    pub fn begin_verification(&mut self) -> Result<(), TransitionError> {
        self.transition(ServiceState::Starting, ServiceState::Verifying)
    }

    pub fn complete_verification(
        &mut self,
        checks: &ProtectionChecks,
    ) -> Result<ServicePlan, TransitionError> {
        if self.state != ServiceState::Verifying {
            return Err(TransitionError::InvalidTransition {
                from: self.state,
                to: if checks.all_pass() {
                    ServiceState::RunningProtected
                } else {
                    ServiceState::FailedClosed
                },
            });
        }

        let plan = verification_plan(checks);
        self.state = if checks.all_pass() {
            ServiceState::RunningProtected
        } else {
            ServiceState::Blocking
        };
        Ok(plan)
    }

    pub fn begin_blocking(&mut self) -> Result<(), TransitionError> {
        match self.state {
            ServiceState::Starting | ServiceState::Verifying | ServiceState::RunningProtected => {
                self.state = ServiceState::Blocking;
                Ok(())
            }
            current => Err(TransitionError::InvalidTransition {
                from: current,
                to: ServiceState::Blocking,
            }),
        }
    }

    pub fn begin_failure(&mut self) -> Result<ServicePlan, TransitionError> {
        self.begin_blocking()?;
        Ok(failure_plan())
    }

    pub fn finish_disconnect(&mut self) -> Result<(), TransitionError> {
        self.transition(ServiceState::Blocking, ServiceState::Stopped)
    }

    pub fn finish_failure(&mut self) -> Result<(), TransitionError> {
        self.transition(ServiceState::Blocking, ServiceState::FailedClosed)
    }

    fn transition(
        &mut self,
        expected: ServiceState,
        next: ServiceState,
    ) -> Result<(), TransitionError> {
        if self.state != expected {
            return Err(TransitionError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProtectionChecks {
    pub tunnel_ready: bool,
    pub gateway_identity_verified: bool,
    pub firewall_policy_present: bool,
    pub routes_verified: bool,
    pub dns_verified: bool,
    pub ipv6_policy_verified: bool,
    pub endpoint_reachable: bool,
}

impl ProtectionChecks {
    /// Every required check must pass before protection can be reported.
    pub fn all_pass(&self) -> bool {
        self.tunnel_ready
            && self.gateway_identity_verified
            && self.firewall_policy_present
            && self.routes_verified
            && self.dns_verified
            && self.ipv6_policy_verified
            && self.endpoint_reachable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    ValidateConfiguration,
    PrepareRestrictedFirewall,
    KeepTrafficBlocked,
    EstablishWireGuardTunnel,
    VerifyTunnelHealth,
    VerifyGatewayIdentity,
    VerifyFirewallPolicy,
    VerifyRoutes,
    VerifyDns,
    VerifyIpv6Policy,
    VerifyEndpointReachability,
    EnterProtectedState,
    TearDownTunnel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePlan {
    pub actions: Vec<ServiceAction>,
    pub resulting_state: ServiceState,
}

/// Validate a parsed configuration before producing a startup plan.
/// This function models policy only; it does not execute OS operations.
pub fn startup_plan_for_config(config: &ClientConfig) -> Result<ServicePlan, ConfigError> {
    config.validate()?;
    Ok(startup_plan())
}

/// Validate local configuration, restrict traffic, then establish the tunnel.
/// Traffic remains blocked while all tunnel and network checks are performed.
pub fn startup_plan() -> ServicePlan {
    ServicePlan {
        actions: vec![
            ServiceAction::ValidateConfiguration,
            ServiceAction::PrepareRestrictedFirewall,
            ServiceAction::KeepTrafficBlocked,
            ServiceAction::EstablishWireGuardTunnel,
            ServiceAction::VerifyTunnelHealth,
            ServiceAction::VerifyGatewayIdentity,
            ServiceAction::VerifyFirewallPolicy,
            ServiceAction::VerifyRoutes,
            ServiceAction::VerifyDns,
            ServiceAction::VerifyIpv6Policy,
            ServiceAction::VerifyEndpointReachability,
        ],
        resulting_state: ServiceState::Verifying,
    }
}

/// Protected state is reachable only after every required check passes.
pub fn verification_plan(checks: &ProtectionChecks) -> ServicePlan {
    if checks.all_pass() {
        ServicePlan {
            actions: vec![ServiceAction::EnterProtectedState],
            resulting_state: ServiceState::RunningProtected,
        }
    } else {
        ServicePlan {
            actions: vec![
                ServiceAction::KeepTrafficBlocked,
                ServiceAction::TearDownTunnel,
            ],
            resulting_state: ServiceState::FailedClosed,
        }
    }
}

/// Normal disconnect blocks traffic before tunnel teardown and returns
/// to Stopped only after the service worker confirms teardown succeeded.
pub fn disconnect_plan() -> ServicePlan {
    ServicePlan {
        actions: vec![
            ServiceAction::KeepTrafficBlocked,
            ServiceAction::TearDownTunnel,
        ],
        resulting_state: ServiceState::Stopped,
    }
}

/// Runtime failure blocks traffic before tunnel teardown.
pub fn failure_plan() -> ServicePlan {
    ServicePlan {
        actions: vec![
            ServiceAction::KeepTrafficBlocked,
            ServiceAction::TearDownTunnel,
        ],
        resulting_state: ServiceState::FailedClosed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_CONFIG: &str = r#"{
        "schema_version": 1,
        "default_gateway": "gateway-east",
        "dns_mode": "tunnel_only",
        "dns_servers": ["1.1.1.1"],
        "gateways": [{
            "id": "gateway-east",
            "name": "Example gateway",
            "endpoint": "198.51.100.20:51820",
            "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        }]
    }"#;

    fn passing_checks() -> ProtectionChecks {
        ProtectionChecks {
            tunnel_ready: true,
            gateway_identity_verified: true,
            firewall_policy_present: true,
            routes_verified: true,
            dns_verified: true,
            ipv6_policy_verified: true,
            endpoint_reachable: true,
        }
    }

    #[test]
    fn invalid_config_is_rejected_before_startup_plan() {
        let config = ClientConfig::parse(
            &VALID_CONFIG.replace("\"schema_version\": 1", "\"schema_version\": 99"),
        )
        .unwrap_err();
        assert_eq!(config, ConfigError::UnsupportedSchemaVersion(99));
    }

    #[test]
    fn valid_config_produces_verifying_startup_plan() {
        let config = ClientConfig::parse(VALID_CONFIG).unwrap();
        let plan = startup_plan_for_config(&config).unwrap();
        assert_eq!(plan.resulting_state, ServiceState::Verifying);
        assert_eq!(plan.actions[0], ServiceAction::ValidateConfiguration);
    }

    #[test]
    fn lifecycle_requires_starting_then_verifying_before_protected() {
        let mut lifecycle = ServiceLifecycle::new();
        assert_eq!(lifecycle.state(), ServiceState::Stopped);
        lifecycle.request_connect().unwrap();
        assert_eq!(lifecycle.state(), ServiceState::Starting);
        lifecycle.begin_verification().unwrap();
        let plan = lifecycle.complete_verification(&passing_checks()).unwrap();

        assert_eq!(plan.resulting_state, ServiceState::RunningProtected);
        assert_eq!(lifecycle.state(), ServiceState::RunningProtected);
    }

    #[test]
    fn lifecycle_rejects_protected_state_without_verification() {
        let mut lifecycle = ServiceLifecycle::new();
        assert!(matches!(
            lifecycle.complete_verification(&passing_checks()),
            Err(TransitionError::InvalidTransition { .. })
        ));
        assert_eq!(lifecycle.state(), ServiceState::Stopped);
    }

    #[test]
    fn lifecycle_failed_verification_cannot_enter_protected() {
        let mut lifecycle = ServiceLifecycle::new();
        lifecycle.request_connect().unwrap();
        lifecycle.begin_verification().unwrap();
        let mut checks = passing_checks();
        checks.ipv6_policy_verified = false;
        let plan = lifecycle.complete_verification(&checks).unwrap();

        assert_eq!(plan.resulting_state, ServiceState::FailedClosed);
        assert_eq!(lifecycle.state(), ServiceState::Blocking);
        lifecycle.finish_failure().unwrap();
        assert_eq!(lifecycle.state(), ServiceState::FailedClosed);
    }

    #[test]
    fn lifecycle_blocks_before_finishing_runtime_failure() {
        let mut lifecycle = ServiceLifecycle::new();
        lifecycle.request_connect().unwrap();
        lifecycle.begin_verification().unwrap();
        lifecycle.complete_verification(&passing_checks()).unwrap();

        let plan = lifecycle.begin_failure().unwrap();
        assert_eq!(lifecycle.state(), ServiceState::Blocking);
        assert_eq!(plan.actions[0], ServiceAction::KeepTrafficBlocked);
        lifecycle.finish_failure().unwrap();
        assert_eq!(lifecycle.state(), ServiceState::FailedClosed);
    }

    #[test]
    fn lifecycle_disconnect_requires_blocking_phase() {
        let mut lifecycle = ServiceLifecycle::new();
        lifecycle.request_connect().unwrap();
        assert!(matches!(
            lifecycle.finish_disconnect(),
            Err(TransitionError::InvalidTransition { .. })
        ));
        lifecycle.begin_blocking().unwrap();
        lifecycle.finish_disconnect().unwrap();
        assert_eq!(lifecycle.state(), ServiceState::Stopped);
    }

    #[test]
    fn public_state_mapping_never_confuses_verifying_with_protected() {
        assert_eq!(
            ReportedState::from(ServiceState::Verifying),
            ReportedState::Verifying
        );
        assert_eq!(
            ReportedState::from(ServiceState::RunningProtected),
            ReportedState::Protected
        );
        assert_ne!(
            ReportedState::from(ServiceState::Verifying),
            ReportedState::Protected
        );
    }

    #[test]
    fn configuration_and_firewall_precede_tunnel_startup() {
        let plan = startup_plan();
        let config = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::ValidateConfiguration)
            .unwrap();
        let firewall = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::PrepareRestrictedFirewall)
            .unwrap();
        let tunnel = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::EstablishWireGuardTunnel)
            .unwrap();

        assert!(config < firewall);
        assert!(firewall < tunnel);
        assert_eq!(plan.resulting_state, ServiceState::Verifying);
    }

    #[test]
    fn traffic_remains_blocked_during_startup() {
        let plan = startup_plan();
        let blocked = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::KeepTrafficBlocked)
            .unwrap();
        let tunnel = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::EstablishWireGuardTunnel)
            .unwrap();

        assert!(blocked < tunnel);
    }

    #[test]
    fn gateway_identity_is_verified_after_tunnel_establishment() {
        let plan = startup_plan();
        let tunnel = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::EstablishWireGuardTunnel)
            .unwrap();
        let identity = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::VerifyGatewayIdentity)
            .unwrap();

        assert!(tunnel < identity);
    }

    #[test]
    fn every_runtime_verification_is_ordered_after_tunnel_startup() {
        let plan = startup_plan();
        let tunnel = plan
            .actions
            .iter()
            .position(|action| *action == ServiceAction::EstablishWireGuardTunnel)
            .unwrap();

        for required in [
            ServiceAction::VerifyTunnelHealth,
            ServiceAction::VerifyGatewayIdentity,
            ServiceAction::VerifyFirewallPolicy,
            ServiceAction::VerifyRoutes,
            ServiceAction::VerifyDns,
            ServiceAction::VerifyIpv6Policy,
            ServiceAction::VerifyEndpointReachability,
        ] {
            let position = plan
                .actions
                .iter()
                .position(|action| *action == required)
                .unwrap();
            assert!(tunnel < position, "{required:?} must follow tunnel startup");
        }
    }

    #[test]
    fn all_checks_are_required_for_protected_state() {
        let plan = verification_plan(&passing_checks());
        assert_eq!(plan.actions, vec![ServiceAction::EnterProtectedState]);
        assert_eq!(plan.resulting_state, ServiceState::RunningProtected);
    }

    #[test]
    fn missing_firewall_policy_fails_closed() {
        let mut checks = passing_checks();
        checks.firewall_policy_present = false;
        let plan = verification_plan(&checks);

        assert_eq!(plan.actions, vec![ServiceAction::KeepTrafficBlocked]);
        assert_eq!(plan.resulting_state, ServiceState::FailedClosed);
    }

    #[test]
    fn untrusted_gateway_identity_fails_closed() {
        let mut checks = passing_checks();
        checks.gateway_identity_verified = false;
        let plan = verification_plan(&checks);

        assert_eq!(plan.actions, vec![ServiceAction::KeepTrafficBlocked]);
        assert_eq!(plan.resulting_state, ServiceState::FailedClosed);
    }

    #[test]
    fn tunnel_failure_fails_closed() {
        let mut checks = passing_checks();
        checks.tunnel_ready = false;
        assert_eq!(
            verification_plan(&checks).resulting_state,
            ServiceState::FailedClosed
        );
    }

    #[test]
    fn route_failure_fails_closed() {
        let mut checks = passing_checks();
        checks.routes_verified = false;
        assert_eq!(
            verification_plan(&checks).resulting_state,
            ServiceState::FailedClosed
        );
    }

    #[test]
    fn endpoint_failure_fails_closed() {
        let mut checks = passing_checks();
        checks.endpoint_reachable = false;
        assert_eq!(
            verification_plan(&checks).resulting_state,
            ServiceState::FailedClosed
        );
    }

    #[test]
    fn dns_failure_fails_closed() {
        let mut checks = passing_checks();
        checks.dns_verified = false;
        assert_eq!(
            verification_plan(&checks).resulting_state,
            ServiceState::FailedClosed
        );
    }

    #[test]
    fn ipv6_failure_fails_closed() {
        let mut checks = passing_checks();
        checks.ipv6_policy_verified = false;
        assert_eq!(
            verification_plan(&checks).resulting_state,
            ServiceState::FailedClosed
        );
    }

    #[test]
    fn runtime_failure_blocks_before_tunnel_teardown() {
        let plan = failure_plan();
        assert_eq!(
            plan.actions,
            vec![
                ServiceAction::KeepTrafficBlocked,
                ServiceAction::TearDownTunnel,
            ]
        );
        assert_eq!(plan.resulting_state, ServiceState::FailedClosed);
    }
}
