#![forbid(unsafe_code)]

use freedom_protocol::ClientCommand;
#[cfg(windows)]
use freedom_protocol::{
    ClientFrame, PROTOCOL_VERSION, RejectionCode, ReportedState, ServerResponse,
};
use std::env;

fn main() {
    let result = run();
    if let Err(message) = result {
        eprintln!("freedom: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    let command = match arguments.as_slice() {
        [command] if command == "status" => ClientCommand::GetStatus,
        [command] if command == "disconnect" => ClientCommand::Disconnect,
        [command, gateway_id] if command == "connect" => {
            ClientCommand::Connect {
                gateway_id: gateway_id.clone(),
            }
        }
        _ => return Err("usage: freedom <status|connect <gateway-id>|disconnect>".into()),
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
                        "VPN provisioning is not configured in this build."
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
