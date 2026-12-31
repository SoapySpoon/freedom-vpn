#![forbid(unsafe_code)]

//! Windows Service Control Manager host.
//!
//! This initial host establishes the Local System service boundary and secure
//! local IPC transport. VPN provisioning is deliberately rejected until a
//! production trust root, client registration flow, and deployed gateway
//! directory are configured. It must not pretend to connect or report
//! protection while those prerequisites are absent.

#[cfg(windows)]
mod windows_service_host {
    use freedom_protocol::{
        ClientCommand, ClientFrame, PROTOCOL_VERSION, RejectionCode, ReportedState,
        ServerFrame, ServerResponse,
    };
    use freedom_windows_ipc::run_server;
    use std::ffi::OsString;
    use std::time::Duration;
    use tokio::sync::watch;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
            ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const SERVICE_NAME: &str = "FREEDOMVPN";

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_arguments: Vec<OsString>) {
        let _ = run_service();
    }

    fn run_service() -> windows_service::Result<()> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let status_handle = service_control_handler::register(
            SERVICE_NAME,
            move |control| match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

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

        let result = runtime.block_on(run_server(shutdown_rx, handle_request));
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

    fn handle_request(frame: ClientFrame) -> ServerFrame {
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
