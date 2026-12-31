#![forbid(unsafe_code)]

//! Versioned, bounded message types and framing for the future local
//! desktop-to-service IPC channel.
//!
//! This crate does not create a named pipe, authenticate a Windows caller,
//! or provide transport encryption. Those responsibilities belong to the
//! Windows service transport and its access-control configuration.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const HEADER_BYTES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFrame {
    pub protocol_version: u16,
    pub request_id: u64,
    pub command: ClientCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientCommand {
    Connect { gateway_id: String },
    Disconnect,
    GetStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFrame {
    pub protocol_version: u16,
    pub request_id: u64,
    pub response: ServerResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerResponse {
    Accepted,
    Status { state: ReportedState },
    Rejected { code: RejectionCode },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedState {
    Disconnected,
    Connecting,
    Verifying,
    Protected,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    InvalidRequest,
    UnsupportedVersion,
    UnknownGateway,
    NotConfigured,
    Busy,
    InternalError,
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    EmptyFrame,
    FrameTooLarge(usize),
    InvalidJson(serde_json::Error),
    UnsupportedVersion(u16),
    InvalidRequestId,
    InvalidGatewayId,
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl ClientFrame {
    pub fn validate(&self) -> Result<(), FrameError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(self.protocol_version));
        }
        if self.request_id == 0 {
            return Err(FrameError::InvalidRequestId);
        }
        if let ClientCommand::Connect { gateway_id } = &self.command {
            if !valid_gateway_id(gateway_id) {
                return Err(FrameError::InvalidGatewayId);
            }
        }
        Ok(())
    }
}

impl ServerFrame {
    pub fn validate(&self) -> Result<(), FrameError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(self.protocol_version));
        }
        if self.request_id == 0 {
            return Err(FrameError::InvalidRequestId);
        }
        Ok(())
    }
}

/// Write one JSON message with a four-byte big-endian length prefix.
/// The payload is bounded before any bytes are written.
pub fn write_client_frame<W: Write>(
    writer: &mut W,
    frame: &ClientFrame,
) -> Result<(), FrameError> {
    frame.validate()?;
    write_json_frame(writer, frame)
}

/// Read and validate one bounded client message.
pub fn read_client_frame<R: Read>(reader: &mut R) -> Result<ClientFrame, FrameError> {
    let frame: ClientFrame = read_json_frame(reader)?;
    frame.validate()?;
    Ok(frame)
}

/// Write one server response with a four-byte big-endian length prefix.
pub fn write_server_frame<W: Write>(
    writer: &mut W,
    frame: &ServerFrame,
) -> Result<(), FrameError> {
    frame.validate()?;
    write_json_frame(writer, frame)
}

/// Read and validate one bounded server response.
pub fn read_server_frame<R: Read>(reader: &mut R) -> Result<ServerFrame, FrameError> {
    let frame: ServerFrame = read_json_frame(reader)?;
    frame.validate()?;
    Ok(frame)
}

fn write_json_frame<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(value).map_err(FrameError::InvalidJson)?;
    if payload.is_empty() {
        return Err(FrameError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge(payload.len()));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| FrameError::FrameTooLarge(payload.len()))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(&payload)?;
    Ok(())
}

fn read_json_frame<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, FrameError> {
    let mut header = [0_u8; HEADER_BYTES];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge(length));
    }

    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(FrameError::InvalidJson)
}

fn valid_gateway_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect_frame() -> ClientFrame {
        ClientFrame {
            protocol_version: PROTOCOL_VERSION,
            request_id: 7,
            command: ClientCommand::Connect {
                gateway_id: "gateway-east-1".into(),
            },
        }
    }

    #[test]
    fn client_frame_round_trips_with_length_prefix() {
        let original = connect_frame();
        let mut bytes = Vec::new();
        write_client_frame(&mut bytes, &original).unwrap();
        let decoded = read_client_frame(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn server_frame_round_trips() {
        let original = ServerFrame {
            protocol_version: PROTOCOL_VERSION,
            request_id: 7,
            response: ServerResponse::Status {
                state: ReportedState::Verifying,
            },
        };
        let mut bytes = Vec::new();
        write_server_frame(&mut bytes, &original).unwrap();
        let decoded = read_server_frame(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let mut frame = connect_frame();
        frame.protocol_version = 99;
        assert!(matches!(
            frame.validate(),
            Err(FrameError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn rejects_zero_request_id() {
        let mut frame = connect_frame();
        frame.request_id = 0;
        assert!(matches!(
            frame.validate(),
            Err(FrameError::InvalidRequestId)
        ));
    }

    #[test]
    fn rejects_invalid_gateway_identifier() {
        let mut frame = connect_frame();
        frame.command = ClientCommand::Connect {
            gateway_id: "../untrusted".into(),
        };
        assert!(matches!(
            frame.validate(),
            Err(FrameError::InvalidGatewayId)
        ));
    }

    #[test]
    fn rejects_zero_length_frame() {
        let mut bytes = [0_u8; HEADER_BYTES];
        assert!(matches!(
            read_client_frame(&mut bytes.as_slice()),
            Err(FrameError::EmptyFrame)
        ));
    }

    #[test]
    fn rejects_oversized_frame_before_allocating_payload() {
        let bytes = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        assert!(matches!(
            read_client_frame(&mut bytes.as_slice()),
            Err(FrameError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn rejects_unknown_json_fields() {
        let payload = br#"{"protocol_version":1,"request_id":1,"command":{"command":"disconnect"},"extra":true}"#;
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        assert!(matches!(
            read_client_frame(&mut bytes.as_slice()),
            Err(FrameError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_unknown_command_fields() {
        let payload = br#"{"protocol_version":1,"request_id":1,"command":{"command":"connect","gateway_id":"gateway-1","extra":true}}"#;
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        assert!(matches!(
            read_client_frame(&mut bytes.as_slice()),
            Err(FrameError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_unknown_response_fields() {
        let payload = br#"{"protocol_version":1,"request_id":1,"response":{"response":"accepted","extra":true}}"#;
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        assert!(matches!(
            read_server_frame(&mut bytes.as_slice()),
            Err(FrameError::InvalidJson(_))
        ));
    }
}
