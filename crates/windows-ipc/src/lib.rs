#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Local-only Windows named-pipe transport.
//!
//! The server pipe DACL grants access only to Local System, Administrators,
//! and interactive users. Remote clients are rejected, and the server checks
//! that clients originate from a non-zero interactive session. The client
//! checks that the pipe server belongs to session zero. Requests are bounded,
//! versioned protocol frames and each connection carries one request.

#[cfg(windows)]
use freedom_protocol::MAX_FRAME_BYTES;
use freedom_protocol::{ClientFrame, ServerFrame};
use std::fmt;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
#[cfg(windows)]
use tokio::sync::Semaphore;
#[cfg(windows)]
use tokio::task::JoinSet;
#[cfg(windows)]
use tokio::time::timeout;

pub const PIPE_NAME: &str = r"\\.\pipe\FREEDOM-VPN-IPC-v1";
#[cfg(windows)]
const IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(windows)]
const CONNECT_POLL: Duration = Duration::from_millis(500);
#[cfg(windows)]
const MAX_CONNECTIONS: usize = 8;
#[cfg(windows)]
const PIPE_BUFFER_BYTES: u32 = (MAX_FRAME_BYTES as u32) + 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    UnsupportedPlatform,
    Io(String),
    Timeout,
    UnauthorizedClient,
    UnauthorizedServer,
    InvalidFrame(String),
    FrameTooLarge,
    Serialization(String),
    HandlerFailed,
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("Windows named-pipe IPC is only available on Windows")
            }
            Self::Io(message) => write!(formatter, "named-pipe I/O failed: {message}"),
            Self::Timeout => formatter.write_str("named-pipe operation timed out"),
            Self::UnauthorizedClient => {
                formatter.write_str("named-pipe client is not an interactive local session")
            }
            Self::UnauthorizedServer => {
                formatter.write_str("named-pipe server is not running in session zero")
            }
            Self::InvalidFrame(message) => {
                write!(formatter, "invalid IPC protocol frame: {message}")
            }
            Self::FrameTooLarge => formatter.write_str("IPC protocol frame exceeds the size limit"),
            Self::Serialization(message) => {
                write!(formatter, "IPC serialization failed: {message}")
            }
            Self::HandlerFailed => formatter.write_str("IPC request handler failed"),
        }
    }
}

impl std::error::Error for IpcError {}

#[cfg(windows)]
async fn read_frame<T: serde::de::DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<T, IpcError> {
    let mut header = [0_u8; 4];
    timeout(IO_TIMEOUT, stream.read_exact(&mut header))
        .await
        .map_err(|_| IpcError::Timeout)?
        .map_err(|error| IpcError::Io(error.to_string()))?;

    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }

    let mut payload = vec![0_u8; length];
    timeout(IO_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| IpcError::Timeout)?
        .map_err(|error| IpcError::Io(error.to_string()))?;

    serde_json::from_slice(&payload).map_err(|error| IpcError::Serialization(error.to_string()))
}

#[cfg(windows)]
async fn write_frame<T: serde::Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &T,
) -> Result<(), IpcError> {
    let payload =
        serde_json::to_vec(frame).map_err(|error| IpcError::Serialization(error.to_string()))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }

    let mut message = Vec::with_capacity(payload.len() + 4);
    message.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    message.extend_from_slice(&payload);
    timeout(IO_TIMEOUT, stream.write_all(&message))
        .await
        .map_err(|_| IpcError::Timeout)?
        .map_err(|error| IpcError::Io(error.to_string()))?;
    timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| IpcError::Timeout)?
        .map_err(|error| IpcError::Io(error.to_string()))?;
    Ok(())
}

#[cfg(windows)]
fn validate_client_frame(frame: &ClientFrame) -> Result<(), IpcError> {
    frame
        .validate()
        .map_err(|error| IpcError::InvalidFrame(format!("{error:?}")))
}

#[cfg(windows)]
fn validate_server_frame(frame: &ServerFrame) -> Result<(), IpcError> {
    frame
        .validate()
        .map_err(|error| IpcError::InvalidFrame(format!("{error:?}")))
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientSessionId, GetNamedPipeServerSessionId,
    };

    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
    const MAX_PIPE_INSTANCES: u32 = 16;

    fn last_error(context: &str) -> IpcError {
        // SAFETY: GetLastError has no pointer arguments and is valid on the
        // current thread immediately after a failed Win32 operation.
        let code = unsafe { GetLastError() };
        IpcError::Io(format!("{context} (Windows error {code})"))
    }

    fn create_server(first_instance: bool) -> Result<NamedPipeServer, IpcError> {
        let mut sddl = PIPE_SDDL.encode_utf16().collect::<Vec<_>>();
        sddl.push(0);
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: sddl is NUL-terminated and remains alive for the call;
        // descriptor is a valid out-pointer and the optional size pointer is null.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(last_error(
                "could not create named-pipe security descriptor",
            ));
        }

        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };

        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first_instance)
            .max_instances(MAX_PIPE_INSTANCES)
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .in_buffer_size(PIPE_BUFFER_BYTES)
            .out_buffer_size(PIPE_BUFFER_BYTES);

        // SAFETY: attributes and its security descriptor remain valid for the
        // duration of CreateNamedPipe; Tokio consumes the descriptor synchronously.
        let result = unsafe {
            options.create_with_security_attributes_raw(
                PIPE_NAME,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
        };
        // SAFETY: descriptor was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // and is released exactly once after CreateNamedPipe has copied its security descriptor.
        unsafe {
            LocalFree(descriptor);
        }
        result.map_err(|error| IpcError::Io(error.to_string()))
    }

    fn authorize_client(pipe: &NamedPipeServer) -> Result<(), IpcError> {
        let mut session_id = u32::MAX;
        // SAFETY: the pipe is a live connected server handle and session_id is
        // a valid writable u32 for the duration of the Win32 call.
        let success =
            unsafe { GetNamedPipeClientSessionId(pipe.as_raw_handle() as HANDLE, &mut session_id) };
        if success == 0 {
            return Err(last_error("could not inspect named-pipe client session"));
        }
        if session_id == 0 {
            return Err(IpcError::UnauthorizedClient);
        }
        Ok(())
    }

    fn authorize_server(pipe: &NamedPipeClient) -> Result<(), IpcError> {
        let mut session_id = u32::MAX;
        // SAFETY: the client owns a live connected pipe handle and session_id
        // is a valid writable u32 for the duration of the Win32 call.
        let success =
            unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle() as HANDLE, &mut session_id) };
        if success == 0 {
            return Err(last_error("could not inspect named-pipe server session"));
        }
        if session_id != 0 {
            return Err(IpcError::UnauthorizedServer);
        }
        Ok(())
    }

    async fn handle_connection<F>(mut pipe: NamedPipeServer, handler: Arc<F>)
    where
        F: Fn(ClientFrame) -> ServerFrame + Send + Sync + 'static,
    {
        let frame: ClientFrame = match read_frame(&mut pipe).await {
            Ok(frame) => frame,
            Err(_) => return,
        };
        if validate_client_frame(&frame).is_err() {
            return;
        }

        let request_id = frame.request_id;
        let response = match tokio::task::spawn_blocking(move || handler(frame)).await {
            Ok(response) => response,
            Err(_) => return,
        };
        if response.request_id != request_id || validate_server_frame(&response).is_err() {
            return;
        }
        let _ = write_frame(&mut pipe, &response).await;
    }

    pub async fn run_server<F>(
        mut shutdown: watch::Receiver<bool>,
        handler: F,
    ) -> Result<(), IpcError>
    where
        F: Fn(ClientFrame) -> ServerFrame + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut tasks = JoinSet::new();
        let mut server = create_server(true)?;

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                connected = timeout(CONNECT_POLL, server.connect()) => {
                    match connected {
                        Err(_) => continue,
                        Ok(Err(error)) => return Err(IpcError::Io(error.to_string())),
                        Ok(Ok(())) => {
                            let connected_pipe = server;
                            server = create_server(false)?;
                            if authorize_client(&connected_pipe).is_err() {
                                continue;
                            }
                            let permit = match semaphore.clone().try_acquire_owned() {
                                Ok(permit) => permit,
                                Err(_) => continue,
                            };
                            let handler = Arc::clone(&handler);
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_connection(connected_pipe, handler).await;
                            });
                        }
                    }
                }
            }
        }

        drop(server);
        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    pub async fn request(frame: &ClientFrame) -> Result<ServerFrame, IpcError> {
        validate_client_frame(frame)?;
        let mut client = ClientOptions::new()
            .open(PIPE_NAME)
            .map_err(|error| IpcError::Io(error.to_string()))?;
        authorize_server(&client)?;
        write_frame(&mut client, frame).await?;
        let response: ServerFrame = read_frame(&mut client).await?;
        validate_server_frame(&response)?;
        if response.request_id != frame.request_id {
            return Err(IpcError::InvalidFrame(
                "response request ID does not match".into(),
            ));
        }
        Ok(response)
    }
}

#[cfg(windows)]
pub use platform::{request, run_server};

#[cfg(not(windows))]
pub async fn run_server<F>(_shutdown: watch::Receiver<bool>, _handler: F) -> Result<(), IpcError>
where
    F: Fn(ClientFrame) -> ServerFrame + Send + Sync + 'static,
{
    Err(IpcError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub async fn request(_frame: &ClientFrame) -> Result<ServerFrame, IpcError> {
    Err(IpcError::UnsupportedPlatform)
}
