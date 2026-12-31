#![forbid(unsafe_code)]

//! Service request dispatch and lifecycle coordination.
//!
//! This crate does not run as a Windows service and does not execute firewall,
//! route, DNS, or WireGuard operations. A future privileged service host must
//! execute returned commands and only report completion after independently
//! verifying each operating-system operation.

use freedom_config::{ClientConfig, ConfigError, DnsMode, Gateway};
use freedom_directory::VerifiedDirectory;
use freedom_protocol::{
    ClientCommand, ClientFrame, FrameError, ReportedState, RejectionCode, ServerFrame,
    ServerResponse, PROTOCOL_VERSION,
};
use freedom_windows_platform::{
    disconnect_plan, ProtectionChecks, ServiceLifecycle, ServicePlan, ServiceState, TransitionError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCommand {
    Connect { gateway: Gateway },
    BlockAndDisconnect { plan: ServicePlan },
    Noop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOutcome {
    pub response: ServerFrame,
    pub command: ServiceCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrchestratorError {
    InvalidConfiguration(ConfigError),
    InvalidTransition(TransitionError),
}

#[derive(Debug)]
pub struct RequestSession {
    last_request_id: u64,
}

impl Default for RequestSession {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestSession {
    pub const fn new() -> Self {
        Self { last_request_id: 0 }
    }

    /// Enforce strictly increasing request IDs within one IPC connection.
    /// A new session must be created for each authenticated pipe connection.
    pub fn dispatch(
        &mut self,
        orchestrator: &mut ServiceOrchestrator,
        frame: &ClientFrame,
    ) -> Result<DispatchOutcome, DispatchError> {
        frame.validate().map_err(DispatchError::InvalidFrame)?;
        if frame.request_id <= self.last_request_id {
            return Err(DispatchError::ReplayedRequestId {
                previous: self.last_request_id,
                received: frame.request_id,
            });
        }
        let outcome = orchestrator.dispatch(frame)?;
        self.last_request_id = frame.request_id;
        Ok(outcome)
    }
}

#[derive(Debug)]
pub enum DispatchError {
    InvalidFrame(FrameError),
    InvalidTransition(TransitionError),
    ReplayedRequestId { previous: u64, received: u64 },
}

pub struct ServiceOrchestrator {
    config: ClientConfig,
    lifecycle: ServiceLifecycle,
}

impl ServiceOrchestrator {
    /// Create an orchestrator from an already-loaded configuration.
    /// Callers must verify signed gateway-directory provenance before using
    /// this constructor for production gateway data.
    pub fn new(config: ClientConfig) -> Result<Self, OrchestratorError> {
        config
            .validate()
            .map_err(OrchestratorError::InvalidConfiguration)?;
        Ok(Self {
            config,
            lifecycle: ServiceLifecycle::new(),
        })
    }

    /// Build the client configuration from a cryptographically verified
    /// directory. DNS servers remain a separate local policy input and are
    /// validated by the shared configuration validator.
    pub fn from_verified_directory(
        directory: &VerifiedDirectory,
        default_gateway: String,
        dns_servers: Vec<String>,
    ) -> Result<Self, OrchestratorError> {
        let config = ClientConfig {
            schema_version: freedom_config::CURRENT_SCHEMA_VERSION,
            default_gateway,
            dns_mode: DnsMode::TunnelOnly,
            dns_servers,
            gateways: directory.gateways().to_vec(),
        };
        Self::new(config)
    }

    pub fn state(&self) -> ServiceState {
        self.lifecycle.state()
    }

    pub fn public_state(&self) -> ReportedState {
        self.lifecycle.state().into()
    }

    pub fn configuration(&self) -> &ClientConfig {
        &self.config
    }

    /// Dispatch a validated protocol request into a constrained service
    /// command. No operating-system operation is performed here.
    fn dispatch(
        &mut self,
        frame: &ClientFrame,
    ) -> Result<DispatchOutcome, DispatchError> {
        frame.validate().map_err(DispatchError::InvalidFrame)?;

        let (response, command) = match &frame.command {
            ClientCommand::Connect { gateway_id } => {
                let Some(gateway) = self
                    .config
                    .gateways
                    .iter()
                    .find(|gateway| gateway.id == *gateway_id)
                    .cloned()
                else {
                    return Ok(self.outcome(
                        frame.request_id,
                        ServerResponse::Rejected {
                            code: RejectionCode::UnknownGateway,
                        },
                        ServiceCommand::Noop,
                    ));
                };

                if self.lifecycle.request_connect().is_err() {
                    (
                        ServerResponse::Rejected {
                            code: RejectionCode::Busy,
                        },
                        ServiceCommand::Noop,
                    )
                } else {
                    (
                        ServerResponse::Accepted,
                        ServiceCommand::Connect { gateway },
                    )
                }
            }
            ClientCommand::Disconnect => match self.lifecycle.state() {
                ServiceState::Stopped | ServiceState::FailedClosed => {
                    (ServerResponse::Accepted, ServiceCommand::Noop)
                }
                ServiceState::Starting
                | ServiceState::Verifying
                | ServiceState::RunningProtected => {
                    self.lifecycle
                        .begin_blocking()
                        .map_err(DispatchError::InvalidTransition)?;
                    (
                        ServerResponse::Accepted,
                        ServiceCommand::BlockAndDisconnect {
                            plan: disconnect_plan(),
                        },
                    )
                }
                ServiceState::Blocking => (
                    ServerResponse::Rejected {
                        code: RejectionCode::Busy,
                    },
                    ServiceCommand::Noop,
                ),
            },
            ClientCommand::GetStatus => (
                ServerResponse::Status {
                    state: self.public_state(),
                },
                ServiceCommand::Noop,
            ),
        };

        Ok(self.outcome(frame.request_id, response, command))
    }

    /// Called by the service worker only after tunnel startup and gateway
    /// identity checks have completed and it is ready to verify network state.
    pub fn begin_verification(&mut self) -> Result<(), OrchestratorError> {
        self.lifecycle
            .begin_verification()
            .map_err(OrchestratorError::InvalidTransition)
    }

    /// Called only after real firewall, route, DNS, IPv6, endpoint, and tunnel
    /// checks have been performed by the privileged service. If checks fail,
    /// execute the returned block-and-teardown plan before calling finish_failure.
    pub fn complete_verification(
        &mut self,
        checks: &ProtectionChecks,
    ) -> Result<ServicePlan, OrchestratorError> {
        self.lifecycle
            .complete_verification(checks)
            .map_err(OrchestratorError::InvalidTransition)
    }

    /// Called after the service worker has successfully blocked traffic and
    /// torn down the tunnel during a user-requested disconnect.
    pub fn finish_disconnect(&mut self) -> Result<(), OrchestratorError> {
        self.lifecycle
            .finish_disconnect()
            .map_err(OrchestratorError::InvalidTransition)
    }

    /// Called after the service worker has blocked traffic and completed its
    /// failure teardown/recovery procedure.
    pub fn finish_failure(&mut self) -> Result<(), OrchestratorError> {
        self.lifecycle
            .finish_failure()
            .map_err(OrchestratorError::InvalidTransition)
    }

    /// Create the fail-closed action plan for a worker that detects a runtime
    /// failure. The worker must execute it before calling finish_failure.
    pub fn runtime_failure_plan(&mut self) -> Result<ServicePlan, OrchestratorError> {
        self.lifecycle
            .begin_failure()
            .map_err(OrchestratorError::InvalidTransition)
    }

    fn outcome(
        &self,
        request_id: u64,
        response: ServerResponse,
        command: ServiceCommand,
    ) -> DispatchOutcome {
        DispatchOutcome {
            response: ServerFrame {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                response,
            },
            command,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use freedom_config::ClientConfig;

    const DIRECTORY_PAYLOAD: &str = r#"{
        "schema_version": 1,
        "sequence": 3,
        "issued_at": 1000,
        "expires_at": 2000,
        "gateways": [{
            "id": "gateway-east",
            "name": "Example gateway",
            "endpoint": "198.51.100.20:51820",
            "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        }]
    }"#;

    fn verified_directory() -> VerifiedDirectory {
        let key = SigningKey::from_bytes(&[9_u8; 32]);
        let mut signed_message = b"FREEDOM VPN gateway directory v1\0".to_vec();
        signed_message.extend_from_slice(DIRECTORY_PAYLOAD.as_bytes());
        let signature = key.sign(&signed_message);
        let envelope = serde_json::json!({
            "payload": STANDARD.encode(DIRECTORY_PAYLOAD.as_bytes()),
            "signature": STANDARD.encode(signature.to_bytes())
        })
        .to_string();

        VerifiedDirectory::verify(
            &envelope,
            &key.verifying_key().to_bytes(),
            1500,
            3,
        )
        .unwrap()
    }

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

    fn orchestrator() -> ServiceOrchestrator {
        let config = ClientConfig::parse(VALID_CONFIG).unwrap();
        ServiceOrchestrator::new(config).unwrap()
    }

    fn request(request_id: u64, command: ClientCommand) -> ClientFrame {
        ClientFrame {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            command,
        }
    }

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
    fn request_session_rejects_replayed_or_out_of_order_ids() {
        let mut service = orchestrator();
        let mut session = RequestSession::new();
        session
            .dispatch(&mut service, &request(10, ClientCommand::GetStatus))
            .unwrap();

        assert!(matches!(
            session.dispatch(&mut service, &request(10, ClientCommand::GetStatus)),
            Err(DispatchError::ReplayedRequestId {
                previous: 10,
                received: 10
            })
        ));
        assert!(matches!(
            session.dispatch(&mut service, &request(9, ClientCommand::GetStatus)),
            Err(DispatchError::ReplayedRequestId {
                previous: 10,
                received: 9
            })
        ));
    }

    #[test]
    fn request_id_sequences_are_scoped_to_each_session() {
        let mut service = orchestrator();
        let mut first = RequestSession::new();
        let mut second = RequestSession::new();

        first
            .dispatch(&mut service, &request(1, ClientCommand::GetStatus))
            .unwrap();
        second
            .dispatch(&mut service, &request(1, ClientCommand::GetStatus))
            .unwrap();
    }

    #[test]
    fn builds_service_configuration_from_verified_directory() {
        let directory = verified_directory();
        let service = ServiceOrchestrator::from_verified_directory(
            &directory,
            "gateway-east".into(),
            vec!["1.1.1.1".into()],
        )
        .unwrap();

        assert_eq!(service.configuration().gateways.len(), 1);
        assert_eq!(service.configuration().default_gateway, "gateway-east");
    }

    #[test]
    fn connect_dispatches_only_a_known_gateway() {
        let mut service = orchestrator();
        let outcome = service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();

        assert_eq!(outcome.response.response, ServerResponse::Accepted);
        assert!(matches!(
            outcome.command,
            ServiceCommand::Connect { ref gateway } if gateway.id == "gateway-east"
        ));
        assert_eq!(service.state(), ServiceState::Starting);
    }

    #[test]
    fn unknown_gateway_is_rejected_without_state_change() {
        let mut service = orchestrator();
        let outcome = service
            .dispatch(&request(
                2,
                ClientCommand::Connect {
                    gateway_id: "not-configured".into(),
                },
            ))
            .unwrap();

        assert_eq!(
            outcome.response.response,
            ServerResponse::Rejected {
                code: RejectionCode::UnknownGateway
            }
        );
        assert_eq!(service.state(), ServiceState::Stopped);
    }

    #[test]
    fn duplicate_connect_request_is_busy() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();
        let second = service
            .dispatch(&request(
                2,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();

        assert_eq!(
            second.response.response,
            ServerResponse::Rejected {
                code: RejectionCode::Busy
            }
        );
    }

    #[test]
    fn get_status_reports_verifying_separately_from_protected() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();
        service.begin_verification().unwrap();

        let outcome = service
            .dispatch(&request(2, ClientCommand::GetStatus))
            .unwrap();
        assert_eq!(
            outcome.response.response,
            ServerResponse::Status {
                state: ReportedState::Verifying
            }
        );
    }

    #[test]
    fn disconnect_returns_block_before_teardown_plan() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();

        let outcome = service
            .dispatch(&request(2, ClientCommand::Disconnect))
            .unwrap();
        assert_eq!(service.state(), ServiceState::Blocking);
        assert!(matches!(
            outcome.command,
            ServiceCommand::BlockAndDisconnect { ref plan }
                if plan.actions.first() == Some(&freedom_windows_platform::ServiceAction::KeepTrafficBlocked)
                    && plan.resulting_state == ServiceState::Stopped
        ));

        service.finish_disconnect().unwrap();
        assert_eq!(service.state(), ServiceState::Stopped);
    }

    #[test]
    fn protected_state_requires_worker_verification() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();
        service.begin_verification().unwrap();
        service.complete_verification(&passing_checks()).unwrap();
        assert_eq!(service.public_state(), ReportedState::Protected);
    }

    #[test]
    fn failed_verification_stays_blocking_until_worker_finishes_failure() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();
        service.begin_verification().unwrap();

        let mut checks = passing_checks();
        checks.dns_verified = false;
        let plan = service.complete_verification(&checks).unwrap();

        assert_eq!(service.state(), ServiceState::Blocking);
        assert_eq!(
            plan.actions.first(),
            Some(&freedom_windows_platform::ServiceAction::KeepTrafficBlocked)
        );
        assert_eq!(
            plan.actions.get(1),
            Some(&freedom_windows_platform::ServiceAction::TearDownTunnel)
        );
        service.finish_failure().unwrap();
        assert_eq!(service.state(), ServiceState::FailedClosed);
    }

    #[test]
    fn runtime_failure_returns_fail_closed_plan() {
        let mut service = orchestrator();
        service
            .dispatch(&request(
                1,
                ClientCommand::Connect {
                    gateway_id: "gateway-east".into(),
                },
            ))
            .unwrap();
        service.begin_verification().unwrap();
        service.complete_verification(&passing_checks()).unwrap();

        let plan = service.runtime_failure_plan().unwrap();
        assert_eq!(service.state(), ServiceState::Blocking);
        assert_eq!(
            plan.actions.first(),
            Some(&freedom_windows_platform::ServiceAction::KeepTrafficBlocked)
        );
        service.finish_failure().unwrap();
        assert_eq!(service.state(), ServiceState::FailedClosed);
    }
}
