#![forbid(unsafe_code)]

//! Persistent Windows Firewall guard.
//!
//! The guard snapshots each active profile's outbound policy, adds narrowly
//! scoped tunnel-control exceptions, and changes default outbound behavior to
//! Block. The policy is stored in Windows' persistent firewall policy store,
//! so it remains active if the FREEDOM or WireGuard process exits.
//!
//! The caller must enable the guard before starting WireGuard, add the tunnel
//! interface allow-rule only after that interface exists, and restore the
//! saved policy only after the tunnel service has stopped.

#[cfg(windows)]
use freedom_windows_storage::ProtectedConfigStore;
use freedom_windows_storage::StoreError;
use std::fmt;
#[cfg(any(windows, test))]
use std::net::SocketAddr;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallError {
    UnsupportedPlatform,
    Storage(StoreError),
    PowerShellMissing,
    InvalidGatewayEndpoint,
    InvalidTunnelAlias,
    InvalidWireGuardExecutable,
    Io(String),
    CommandFailed {
        action: &'static str,
        exit_code: Option<i32>,
    },
}

impl fmt::Display for FirewallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("persistent firewall guard is Windows-only")
            }
            Self::Storage(error) => write!(formatter, "protected firewall storage failed: {error}"),
            Self::PowerShellMissing => {
                formatter.write_str("Windows PowerShell executable is missing")
            }
            Self::InvalidGatewayEndpoint => {
                formatter.write_str("gateway endpoint must be an IP-literal socket address")
            }
            Self::InvalidTunnelAlias => {
                formatter.write_str("invalid WireGuard tunnel interface alias")
            }
            Self::InvalidWireGuardExecutable => {
                formatter.write_str("invalid WireGuard executable path")
            }
            Self::Io(message) => write!(formatter, "firewall process I/O failed: {message}"),
            Self::CommandFailed { action, exit_code } => {
                write!(
                    formatter,
                    "firewall action {action} failed with exit code {exit_code:?}"
                )
            }
        }
    }
}

impl std::error::Error for FirewallError {}

impl From<StoreError> for FirewallError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

#[cfg(windows)]
pub struct FirewallGuard {
    powershell_exe: PathBuf,
    script_path: PathBuf,
    state_path: PathBuf,
}

#[cfg(windows)]
impl FirewallGuard {
    /// Construct the guard as Local System. The embedded PowerShell script is
    /// copied into the ACL-restricted FREEDOM ProgramData directory.
    pub fn new() -> Result<Self, FirewallError> {
        let store = ProtectedConfigStore::new()?;
        let script = include_str!("../../../scripts/FREEDOM-Firewall.ps1");
        let script_path = store.write_firewall_script(script)?;
        let state_path = store.firewall_state_path();
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let powershell_exe = system_root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");

        if !powershell_exe.is_file() {
            return Err(FirewallError::PowerShellMissing);
        }

        Ok(Self {
            powershell_exe,
            script_path,
            state_path,
        })
    }

    /// Enable persistent outbound blocking before tunnel startup. Only the
    /// WireGuard process may reach the configured UDP gateway endpoint.
    pub fn enable(
        &self,
        gateway_endpoint: &str,
        wireguard_exe: &Path,
    ) -> Result<(), FirewallError> {
        let endpoint = parse_gateway_endpoint(gateway_endpoint)?;
        validate_wireguard_executable(wireguard_exe)?;
        self.run_action(
            "Enable",
            Some(wireguard_exe),
            Some(&endpoint.ip().to_string()),
            Some(endpoint.port()),
            None,
        )
    }

    /// Allow outbound traffic only on the named WireGuard interface. This is
    /// called after the adapter exists; all other outbound traffic remains
    /// blocked by the persistent default policy.
    pub fn allow_tunnel_interface(&self, tunnel_alias: &str) -> Result<(), FirewallError> {
        validate_tunnel_alias(tunnel_alias)?;
        self.run_action("AllowTunnel", None, None, None, Some(tunnel_alias))
    }

    /// Verify the persistent outbound block and all required allow-rules.
    pub fn verify(&self) -> Result<(), FirewallError> {
        self.run_action("Verify", None, None, None, None)
    }

    /// Restore each firewall profile's saved outbound policy and remove
    /// FREEDOM rules. Call only after the WireGuard tunnel service is stopped.
    pub fn restore(&self) -> Result<(), FirewallError> {
        self.run_action("Restore", None, None, None, None)
    }

    fn run_action(
        &self,
        action: &'static str,
        wireguard_exe: Option<&Path>,
        gateway_address: Option<&str>,
        gateway_port: Option<u16>,
        tunnel_alias: Option<&str>,
    ) -> Result<(), FirewallError> {
        use std::process::Command;

        let mut command = Command::new(&self.powershell_exe);
        command
            .arg("-NoLogo")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&self.script_path)
            .arg("-Action")
            .arg(action)
            .arg("-StatePath")
            .arg(&self.state_path);

        if let Some(path) = wireguard_exe {
            command.arg("-WireGuardExe").arg(path);
        }
        if let Some(address) = gateway_address {
            command.arg("-GatewayAddress").arg(address);
        }
        if let Some(port) = gateway_port {
            command.arg("-GatewayPort").arg(port.to_string());
        }
        if let Some(alias) = tunnel_alias {
            command.arg("-TunnelAlias").arg(alias);
        }

        let output = command
            .output()
            .map_err(|error| FirewallError::Io(error.to_string()))?;
        if !output.status.success() {
            return Err(FirewallError::CommandFailed {
                action,
                exit_code: output.status.code(),
            });
        }
        Ok(())
    }
}

#[cfg(windows)]
fn validate_wireguard_executable(path: &Path) -> Result<(), FirewallError> {
    use std::fs;
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    if !path.is_absolute() {
        return Err(FirewallError::InvalidWireGuardExecutable);
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| FirewallError::InvalidWireGuardExecutable)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_file() {
        return Err(FirewallError::InvalidWireGuardExecutable);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn parse_gateway_endpoint(endpoint: &str) -> Result<SocketAddr, FirewallError> {
    let socket: SocketAddr = endpoint
        .parse()
        .map_err(|_| FirewallError::InvalidGatewayEndpoint)?;
    if socket.port() == 0 || socket.ip().is_unspecified() || socket.ip().is_multicast() {
        return Err(FirewallError::InvalidGatewayEndpoint);
    }
    Ok(socket)
}

#[cfg(any(windows, test))]
fn validate_tunnel_alias(alias: &str) -> Result<(), FirewallError> {
    if alias.is_empty()
        || alias.len() > 32
        || !alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(FirewallError::InvalidTunnelAlias);
    }
    Ok(())
}

#[cfg(not(windows))]
pub struct FirewallGuard;

#[cfg(not(windows))]
impl FirewallGuard {
    pub fn new() -> Result<Self, FirewallError> {
        Err(FirewallError::UnsupportedPlatform)
    }

    pub fn enable(
        &self,
        _gateway_endpoint: &str,
        _wireguard_exe: &Path,
    ) -> Result<(), FirewallError> {
        Err(FirewallError::UnsupportedPlatform)
    }

    pub fn allow_tunnel_interface(&self, _tunnel_alias: &str) -> Result<(), FirewallError> {
        Err(FirewallError::UnsupportedPlatform)
    }

    pub fn verify(&self) -> Result<(), FirewallError> {
        Err(FirewallError::UnsupportedPlatform)
    }

    pub fn restore(&self) -> Result<(), FirewallError> {
        Err(FirewallError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tunnel_alias() {
        assert!(validate_tunnel_alias("freedom").is_ok());
        assert_eq!(
            validate_tunnel_alias("../freedom"),
            Err(FirewallError::InvalidTunnelAlias)
        );
    }

    #[test]
    fn endpoint_requires_ip_literal_and_nonzero_port() {
        assert!("198.51.100.20:51820".parse::<SocketAddr>().is_ok());
        assert_eq!(
            parse_gateway_endpoint("vpn.example.com:51820"),
            Err(FirewallError::InvalidGatewayEndpoint)
        );
        assert_eq!(
            parse_gateway_endpoint("198.51.100.20:0"),
            Err(FirewallError::InvalidGatewayEndpoint)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn firewall_guard_is_unavailable_off_windows() {
        assert!(matches!(
            FirewallGuard::new(),
            Err(FirewallError::UnsupportedPlatform)
        ));
    }
}
