#![forbid(unsafe_code)]

//! Windows Service Control Manager host.
//!
//! The service loads deployment-specific trust anchors from its ACL-protected
//! bootstrap file. It fails closed when that file or the deployed control plane
//! is unavailable, and only reports Protected after the runtime verifies the
//! signed directory, signed lease, WireGuard routes, handshake, and firewall.

#[cfg(windows)]
mod windows_service_host {
    use freedom_config::BootstrapConfig;
    use freedom_control_client::{ControlClientError, ControlPlaneClient, LeasePoll};
    use freedom_protocol::{
        ClientCommand, ClientFrame, RejectionCode, ReportedState, ServerFrame, ServerResponse,
        PROTOCOL_VERSION,
    };
    use freedom_windows_ipc::run_server;
    use freedom_windows_runtime::{RuntimeError, TunnelHandle, TunnelManager};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::runtime::Handle;
    use tokio::sync::{watch, Mutex as AsyncMutex};
    use zeroize::Zeroizing;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const SERVICE_NAME: &str = "FREEDOMVPN";
    const MAX_LEASE_POLL_ATTEMPTS: usize = 180;

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_arguments: Vec<std::ffi::OsString>) {
        let _ = run_service();
    }

    fn run_service() -> windows_service::Result<()> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let status_handle =
            service_control_handler::register(SERVICE_NAME, move |control| match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        })?;

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => {
                status_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Stopped,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::ServiceSpecific(2),
                    checkpoint: 0,
                    wait_hint: Duration::ZERO,
                    process_id: None,
                })?;
                return Ok(());
            }
        };

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })?;

        // If bootstrap configuration is not installed or invalid, the IPC
        // endpoint remains available but Connect is rejected as NotConfigured.
        let controller = ServiceController::new(shutdown_rx.clone()).ok().map(Arc::new);
        let runtime_handle = runtime.handle().clone();
        if let Some(controller) = &controller {
            // Re-establish and verify protection after service restarts.
            controller.start_background(&runtime_handle);
        }
        let request_controller = controller.clone();
        let request_runtime = runtime_handle.clone();
        let result = runtime.block_on(run_server(shutdown_rx, move |frame| {
            if let Some(controller) = &request_controller {
                controller.handle_request(frame, &request_runtime)
            } else {
                not_configured_response(frame)
            }
        }));

        if let Some(controller) = &controller {
            runtime.block_on(controller.shutdown());
        }

        let exit_code = if result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        };
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 1,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        })?;
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })?;
        Ok(())
    }

    struct ServiceController {
        manager: Arc<TunnelManager>,
        bootstrap: BootstrapConfig,
        control: ControlPlaneClient,
        state: Mutex<ReportedState>,
        tunnel: Mutex<Option<TunnelHandle>>,
        operation: Arc<AsyncMutex<()>>,
        shutdown: watch::Receiver<bool>,
    }

    impl ServiceController {
        fn new(shutdown: watch::Receiver<bool>) -> Result<Self, ()> {
            let manager = Arc::new(TunnelManager::new().map_err(|_| ())?);
            let bootstrap_json = manager.load_bootstrap_config().map_err(|_| ())?;
            let bootstrap = BootstrapConfig::parse(&bootstrap_json).map_err(|_| ())?;
            let control = ControlPlaneClient::new(bootstrap.control_plane_url()).map_err(|_| ())?;
            Ok(Self {
                manager,
                bootstrap,
                control,
                state: Mutex::new(ReportedState::Disconnected),
                tunnel: Mutex::new(None),
                operation: Arc::new(AsyncMutex::new(())),
                shutdown,
            })
        }

        fn start_background(self: &Arc<Self>, runtime: &Handle) {
            let _ = self.begin_connect(self.bootstrap.default_gateway().to_owned(), runtime);
        }

        fn handle_request(
            self: &Arc<Self>,
            frame: ClientFrame,
            runtime: &Handle,
        ) -> ServerFrame {
            let response = match frame.command {
                ClientCommand::GetStatus => ServerResponse::Status {
                    state: self.current_state(),
                },
                ClientCommand::Disconnect => self.disconnect(),
                ClientCommand::Connect { gateway_id } => {
                    self.begin_connect(gateway_id, runtime)
                }
            };
            ServerFrame {
                protocol_version: PROTOCOL_VERSION,
                request_id: frame.request_id,
                response,
            }
        }

        fn begin_connect(
            self: &Arc<Self>,
            gateway_id: String,
            runtime: &Handle,
        ) -> ServerResponse {
            if gateway_id != self.bootstrap.default_gateway() {
                return ServerResponse::Rejected {
                    code: RejectionCode::UnknownGateway,
                };
            }
            let operation = match Arc::clone(&self.operation).try_lock_owned() {
                Ok(operation) => operation,
                Err(_) => {
                    return ServerResponse::Rejected {
                        code: RejectionCode::Busy,
                    };
                }
            };
            if self.current_state() == ReportedState::Protected {
                drop(operation);
                return ServerResponse::Status {
                    state: ReportedState::Protected,
                };
            }
            self.set_state(ReportedState::Connecting);
            let controller = Arc::clone(self);
            runtime.spawn(async move {
                let _operation = operation;
                match controller.establish_tunnel().await {
                    Ok(tunnel) => {
                        *controller
                            .tunnel
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tunnel);
                        controller.set_state(ReportedState::Protected);
                    }
                    Err(()) => controller.set_state(ReportedState::Failed),
                }
            });
            ServerResponse::Accepted
        }

        fn disconnect(&self) -> ServerResponse {
            let _operation = match Arc::clone(&self.operation).try_lock_owned() {
                Ok(operation) => operation,
                Err(_) => {
                    return ServerResponse::Rejected {
                        code: RejectionCode::Busy,
                    };
                }
            };
            let tunnel = self
                .tunnel
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(tunnel) = tunnel {
                if self.manager.stop(&tunnel).is_err() {
                    self.set_state(ReportedState::Blocked);
                    return ServerResponse::Rejected {
                        code: RejectionCode::InternalError,
                    };
                }
                self.set_state(ReportedState::Disconnected);
            }
            ServerResponse::Status {
                state: self.current_state(),
            }
        }

        async fn establish_tunnel(&self) -> Result<TunnelHandle, ()> {
            let manager = Arc::clone(&self.manager);
            let keypair =
                run_runtime_blocking(move || manager.load_or_create_client_keypair()).await?;
            let client_public_key = keypair.public_key().to_base64();

            let directory_envelope = tokio::select! {
                _ = self.wait_for_shutdown() => return Err(()),
                result = self.control.fetch_signed_directory() => result.map_err(|_| ())?,
            };
            let directory_root = self.bootstrap.directory_root_public_key().map_err(|_| ())?;
            let manager = Arc::clone(&self.manager);
            let directory = run_runtime_blocking(move || {
                manager.verify_directory(&directory_envelope, &directory_root)
            })
            .await?;
            if directory.gateway(self.bootstrap.default_gateway()).is_none() {
                return Err(());
            }

            let token = self.acquire_registration_token(&client_public_key).await?;
            let lease_envelope = self
                .poll_for_lease(&client_public_key, token)
                .await?;
            let provisioning_root = self.bootstrap.provisioning_public_key().map_err(|_| ())?;
            let manager = Arc::clone(&self.manager);
            let (directory, lease) = run_runtime_blocking(move || {
                let lease = manager.verify_lease(
                    &lease_envelope,
                    &provisioning_root,
                    &directory,
                    &client_public_key,
                )?;
                Ok((directory, lease))
            })
            .await?;
            if lease.gateway_id() != self.bootstrap.default_gateway() {
                return Err(());
            }

            self.set_state(ReportedState::Verifying);
            let mtu = self.bootstrap.mtu();
            let manager = Arc::clone(&self.manager);
            run_runtime_blocking(move || {
                manager.start(&directory, &lease, keypair.private_key(), mtu)
            })
            .await
        }

        async fn acquire_registration_token(
            &self,
            client_public_key: &str,
        ) -> Result<Zeroizing<String>, ()> {
            let manager = Arc::clone(&self.manager);
            match run_runtime_blocking(move || manager.load_registration_token()).await? {
                Some(token) => Ok(token),
                None => self.register_client(client_public_key).await,
            }
        }

        async fn register_client(
            &self,
            client_public_key: &str,
        ) -> Result<Zeroizing<String>, ()> {
            let registration = tokio::select! {
                _ = self.wait_for_shutdown() => return Err(()),
                result = self.control.register_client(
                    self.bootstrap.default_gateway(),
                    client_public_key,
                ) => result.map_err(|_| ())?,
            };
            let token = Zeroizing::new(registration.registration_token().to_owned());
            let stored_token = Zeroizing::new(token.to_string());
            let manager = Arc::clone(&self.manager);
            run_runtime_blocking(move || manager.save_registration_token(stored_token.as_str()))
                .await?;
            Ok(token)
        }

        async fn poll_for_lease(
            &self,
            client_public_key: &str,
            mut token: Zeroizing<String>,
        ) -> Result<String, ()> {
            let mut re_registered = false;
            for _ in 0..MAX_LEASE_POLL_ATTEMPTS {
                let poll_result = tokio::select! {
                    _ = self.wait_for_shutdown() => return Err(()),
                    result = self.control.poll_lease(token.as_str()) => result,
                };
                match poll_result {
                    Ok(LeasePoll::Ready { signed_envelope }) => return Ok(signed_envelope),
                    Ok(LeasePoll::Pending { retry_after_secs }) => {
                        tokio::select! {
                            _ = self.wait_for_shutdown() => return Err(()),
                            _ = tokio::time::sleep(Duration::from_secs(
                                u64::from(retry_after_secs.clamp(1, 30)),
                            )) => {}
                        }
                    }
                    Err(ControlClientError::ServerRejected) if !re_registered => {
                        let manager = Arc::clone(&self.manager);
                        run_runtime_blocking(move || manager.remove_registration_token()).await?;
                        token = self.register_client(client_public_key).await?;
                        re_registered = true;
                    }
                    Err(_) => return Err(()),
                }
            }
            Err(())
        }

        async fn shutdown(&self) {
            let _operation = self.operation.lock().await;
            let tunnel = self
                .tunnel
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(tunnel) = tunnel {
                let manager = Arc::clone(&self.manager);
                if run_runtime_blocking(move || manager.stop(&tunnel))
                    .await
                    .is_err()
                {
                    self.set_state(ReportedState::Blocked);
                } else {
                    self.set_state(ReportedState::Disconnected);
                }
            }
        }

        async fn wait_for_shutdown(&self) {
            let mut shutdown = self.shutdown.clone();
            if *shutdown.borrow() {
                return;
            }
            let _ = shutdown.changed().await;
        }

        fn current_state(&self) -> ReportedState {
            *self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        fn set_state(&self, state: ReportedState) {
            *self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = state;
        }
    }

    async fn run_runtime_blocking<T, F>(operation: F) -> Result<T, ()>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, RuntimeError> + Send + 'static,
    {
        tokio::task::spawn_blocking(operation)
            .await
            .map_err(|_| ())?
            .map_err(|_| ())
    }

    fn not_configured_response(frame: ClientFrame) -> ServerFrame {
        let response = match frame.command {
            ClientCommand::GetStatus | ClientCommand::Disconnect => ServerResponse::Status {
                state: ReportedState::Disconnected,
            },
            ClientCommand::Connect { .. } => ServerResponse::Rejected {
                code: RejectionCode::NotConfigured,
            },
        };
        ServerFrame {
            protocol_version: PROTOCOL_VERSION,
            request_id: frame.request_id,
            response,
        }
    }
}

#[cfg(windows)]
fn main() {
    let _ = windows_service_host::dispatch();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("freedom-service can only run as a Windows service.");
}
