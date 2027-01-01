#![forbid(unsafe_code)]

#[cfg(windows)]
use freedom_config::{BootstrapConfig, MAX_BOOTSTRAP_BYTES};
use freedom_protocol::ClientCommand;
#[cfg(windows)]
use freedom_protocol::{
    ClientFrame, RejectionCode, ReportedState, ServerResponse, PROTOCOL_VERSION,
};
#[cfg(windows)]
use freedom_windows_storage::{ProtectedConfigStore, StoreError};
use std::env;
#[cfg(windows)]
use std::io::Read;

fn main() {
    let result = run();
    if let Err(message) = result {
        eprintln!("freedom: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    if let [command, path] = arguments.as_slice() {
        if command == "configure-bootstrap" {
            return configure_bootstrap(path);
        }
    }
    let command = match arguments.as_slice() {
        [command] if command == "status" => ClientCommand::GetStatus,
        [command] if command == "disconnect" => ClientCommand::Disconnect,
        [command, gateway_id] if command == "connect" => ClientCommand::Connect {
            gateway_id: gateway_id.clone(),
        },
        _ => return Err(
            "usage: freedom <status|connect <gateway-id>|disconnect|configure-bootstrap <file>>"
                .into(),
        ),
    };

    #[cfg(windows)]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let frame = ClientFrame {
            protocol_version: PROTOCOL_VERSION,
            request_id: 1,
            command,
        };
        let response = runtime
            .block_on(freedom_windows_ipc::request(&frame))
            .map_err(|error| error.to_string())?;
        match response.response {
            ServerResponse::Status { state } => {
                println!("FREEDOM state: {}", state_name(state));
                Ok(())
            }
            ServerResponse::Accepted => {
                println!("Request accepted.");
                Ok(())
            }
            ServerResponse::Rejected { code } => {
                let message = match code {
                    RejectionCode::NotConfigured => {
                        "Bootstrap configuration is missing or invalid; install it with configure-bootstrap."
                    }
                    RejectionCode::UnknownGateway => "The requested gateway is unknown.",
                    RejectionCode::Busy => "The VPN service is busy.",
                    RejectionCode::UnsupportedVersion => "The IPC protocol version is unsupported.",
                    RejectionCode::InvalidRequest => "The service rejected the request.",
                    RejectionCode::InternalError => "The service encountered an internal error.",
                };
                Err(message.into())
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = command;
        Err("the FREEDOM service client is available only on Windows".into())
    }
}

#[cfg(windows)]
fn configure_bootstrap(path: &str) -> Result<(), String> {
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut contents = String::new();
    file.take((MAX_BOOTSTRAP_BYTES + 1) as u64)
        .read_to_string(&mut contents)
        .map_err(|error| error.to_string())?;
    if contents.len() > MAX_BOOTSTRAP_BYTES {
        return Err("bootstrap file exceeds the 8 KiB limit".into());
    }
    BootstrapConfig::parse(&contents)
        .map_err(|_| "bootstrap configuration failed validation".to_owned())?;

    let store = ProtectedConfigStore::new().map_err(|error| error.to_string())?;
    match store.write_bootstrap_config(&contents) {
        Ok(()) => {}
        Err(StoreError::BootstrapConfigAlreadyExists) => {
            store
                .remove_bootstrap_config()
                .map_err(|error| error.to_string())?;
            store
                .write_bootstrap_config(&contents)
                .map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    println!("Bootstrap configuration installed. Restart the FREEDOMVPN service to apply it.");
    Ok(())
}

#[cfg(not(windows))]
fn configure_bootstrap(_path: &str) -> Result<(), String> {
    Err("bootstrap installation is available only on Windows".into())
}

#[cfg(windows)]
fn state_name(state: ReportedState) -> &'static str {
    match state {
        ReportedState::Disconnected => "Disconnected",
        ReportedState::Connecting => "Connecting",
        ReportedState::Verifying => "Verifying",
        ReportedState::Protected => "Protected",
        ReportedState::Blocked => "Blocked",
        ReportedState::Failed => "Failed",
    }
}
