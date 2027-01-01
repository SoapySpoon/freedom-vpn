#![forbid(unsafe_code)]

//! Narrow process integration with the official WireGuard for Windows tools.
//!
//! This crate invokes wireguard.exe with an encrypted .conf.dpapi file and
//! uses wg.exe latest-handshakes output to verify a configured peer handshake.
//! It does not implement WireGuard cryptography, install firewall policy,
//! verify routes or DNS, or establish a complete kill switch.

use freedom_secrets::{KeyPair, PrivateKey, PublicKey};
use std::fmt;
#[cfg(any(windows, test))]
use std::path::Component;
use std::path::{Path, PathBuf};

pub const MAX_HANDSHAKE_OUTPUT_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_HANDSHAKE_AGE_SECS: u64 = 180;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireGuardError {
    UnsupportedPlatform,
    InvalidTunnelName,
    InvalidConfigPath,
    ConfigMissing,
    ExecutableMissing,
    ExecutableReparsePoint,
    ServiceManagerMissing,
    ServiceManagerReparsePoint,
    Io(String),
    CommandFailed {
        tool: &'static str,
        exit_code: Option<i32>,
    },
    OutputTooLarge,
    InvalidHandshakeOutput,
    PeerNotConfigured,
    InvalidAllowedIps,
    InterfaceIdentityMismatch,
    KeyGenerationFailed,
    InvalidPrivateKeyOutput,
    InvalidPublicKeyOutput,
    HandshakeMissing,
    HandshakeFromFuture,
    HandshakeStale {
        age_secs: u64,
        maximum_age_secs: u64,
    },
}

impl fmt::Display for WireGuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("WireGuard CLI integration is Windows-only")
            }
            Self::InvalidTunnelName => formatter.write_str("invalid WireGuard tunnel name"),
            Self::InvalidConfigPath => {
                formatter.write_str("invalid encrypted WireGuard config path")
            }
            Self::ConfigMissing => {
                formatter.write_str("encrypted WireGuard config file is missing")
            }
            Self::ExecutableMissing => {
                formatter.write_str("official WireGuard executable is missing")
            }
            Self::ExecutableReparsePoint => {
                formatter.write_str("WireGuard executable cannot be a reparse point")
            }
            Self::ServiceManagerMissing => {
                formatter.write_str("Windows service manager executable is missing")
            }
            Self::ServiceManagerReparsePoint => {
                formatter.write_str("Windows service manager executable is invalid")
            }
            Self::Io(message) => write!(formatter, "WireGuard process I/O failed: {message}"),
            Self::CommandFailed { tool, exit_code } => {
                write!(formatter, "{tool} failed with exit code {exit_code:?}")
            }
            Self::OutputTooLarge => {
                formatter.write_str("WireGuard command output exceeds the size limit")
            }
            Self::InvalidHandshakeOutput => {
                formatter.write_str("wg.exe returned invalid handshake output")
            }
            Self::PeerNotConfigured => {
                formatter.write_str("expected gateway peer is not configured in the tunnel")
            }
            Self::InvalidAllowedIps => formatter
                .write_str("tunnel does not have the required full-tunnel IPv4 and IPv6 routes"),
            Self::InterfaceIdentityMismatch => formatter
                .write_str("active WireGuard interface key does not match the local client key"),
            Self::KeyGenerationFailed => formatter.write_str("WireGuard key generation failed"),
            Self::InvalidPrivateKeyOutput => {
                formatter.write_str("wg.exe returned invalid private-key output")
            }
            Self::InvalidPublicKeyOutput => {
                formatter.write_str("wg.exe returned invalid public-key output")
            }
            Self::HandshakeMissing => {
                formatter.write_str("no handshake has been recorded for the gateway")
            }
            Self::HandshakeFromFuture => {
                formatter.write_str("gateway handshake timestamp is in the future")
            }
            Self::HandshakeStale {
                age_secs,
                maximum_age_secs,
            } => {
                write!(
                    formatter,
                    "gateway handshake is stale ({age_secs}s; maximum {maximum_age_secs}s)"
                )
            }
        }
    }
}

impl std::error::Error for WireGuardError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeEvidence {
    pub public_key: String,
    pub last_handshake_unix_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullTunnelEvidence {
    pub interface_public_key: String,
    pub peer_public_key: String,
    pub allowed_ips: Vec<String>,
    pub last_handshake_unix_secs: u64,
}

pub struct WireGuardCli {
    wireguard_exe: PathBuf,
    #[cfg(windows)]
    wg_exe: PathBuf,
}

impl WireGuardCli {
    #[cfg(windows)]
    pub fn discover() -> Result<Self, WireGuardError> {
        use std::fs;
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let directory = program_files.join("WireGuard");
        let wireguard_exe = directory.join("wireguard.exe");
        let wg_exe = directory.join("wg.exe");

        for executable in [&wireguard_exe, &wg_exe] {
            let metadata =
                fs::symlink_metadata(executable).map_err(|_| WireGuardError::ExecutableMissing)?;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(WireGuardError::ExecutableReparsePoint);
            }
            if !metadata.is_file() {
                return Err(WireGuardError::ExecutableMissing);
            }
        }

        Ok(Self {
            wireguard_exe,
            wg_exe,
        })
    }

    #[cfg(not(windows))]
    pub fn discover() -> Result<Self, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Derive the public key for a private key using official wg.exe.
    #[cfg(windows)]
    pub fn public_key_for_private(
        &self,
        private_key: &PrivateKey,
    ) -> Result<PublicKey, WireGuardError> {
        private_key.with_base64(|encoded_private| self.derive_public_key(encoded_private))
    }

    #[cfg(not(windows))]
    pub fn public_key_for_private(
        &self,
        _private_key: &PrivateKey,
    ) -> Result<PublicKey, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    #[cfg(windows)]
    fn derive_public_key(&self, encoded_private: &str) -> Result<PublicKey, WireGuardError> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new(&self.wg_exe)
            .arg("pubkey")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WireGuardError::KeyGenerationFailed);
        };
        if let Err(error) = stdin
            .write_all(encoded_private.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
        {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(WireGuardError::Io(error.to_string()));
        }
        drop(stdin);

        let output = child
            .wait_with_output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;
        if !output.status.success() {
            return Err(WireGuardError::KeyGenerationFailed);
        }
        if output.stdout.is_empty() || output.stdout.len() > 128 {
            return Err(WireGuardError::InvalidPublicKeyOutput);
        }
        let public_text = std::str::from_utf8(&output.stdout)
            .map_err(|_| WireGuardError::InvalidPublicKeyOutput)?;
        PublicKey::from_base64(public_text.trim())
            .map_err(|_| WireGuardError::InvalidPublicKeyOutput)
    }

    /// Generate a client keypair using the official wg.exe implementation.
    /// The private key remains in a non-printable, zeroizing wrapper.
    #[cfg(windows)]
    pub fn generate_keypair(&self) -> Result<KeyPair, WireGuardError> {
        use std::process::{Command, Stdio};
        use zeroize::Zeroizing;

        let mut output = Command::new(&self.wg_exe)
            .arg("genkey")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;
        let private_output = Zeroizing::new(std::mem::take(&mut output.stdout));
        if !output.status.success() {
            return Err(WireGuardError::KeyGenerationFailed);
        }
        if private_output.is_empty() || private_output.len() > 128 {
            return Err(WireGuardError::InvalidPrivateKeyOutput);
        }
        let private_text = std::str::from_utf8(&private_output)
            .map_err(|_| WireGuardError::InvalidPrivateKeyOutput)?;
        let private_key = PrivateKey::from_base64(private_text.trim())
            .map_err(|_| WireGuardError::InvalidPrivateKeyOutput)?;
        let public_key = self.public_key_for_private(&private_key)?;
        Ok(KeyPair::new(private_key, public_key))
    }

    #[cfg(not(windows))]
    pub fn generate_keypair(&self) -> Result<KeyPair, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Return the installed official WireGuard executable path for
    /// narrowly scoped firewall exceptions.
    pub fn wireguard_executable(&self) -> &Path {
        &self.wireguard_exe
    }

    /// Install and start a tunnel service using an encrypted .conf.dpapi file.
    /// No plaintext tunnel configuration is passed on the command line.
    #[cfg(windows)]
    pub fn install_tunnel_service(
        &self,
        encrypted_config_path: &Path,
    ) -> Result<(), WireGuardError> {
        use std::fs;
        use std::os::windows::fs::MetadataExt;
        use std::process::Command;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        tunnel_name_from_config_path(encrypted_config_path)?;
        let metadata = fs::symlink_metadata(encrypted_config_path)
            .map_err(|_| WireGuardError::ConfigMissing)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_file() {
            return Err(WireGuardError::InvalidConfigPath);
        }
        let protected_directory = protected_config_directory()?;
        let canonical_config = encrypted_config_path
            .canonicalize()
            .map_err(|_| WireGuardError::InvalidConfigPath)?;
        if canonical_config.parent() != Some(protected_directory.as_path()) {
            return Err(WireGuardError::InvalidConfigPath);
        }

        let output = Command::new(&self.wireguard_exe)
            .arg("/installtunnelservice")
            .arg(&canonical_config)
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;

        if !output.status.success() {
            return Err(WireGuardError::CommandFailed {
                tool: "wireguard.exe",
                exit_code: output.status.code(),
            });
        }

        Ok(())
    }

    #[cfg(not(windows))]
    pub fn install_tunnel_service(
        &self,
        _encrypted_config_path: &Path,
    ) -> Result<(), WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Check whether the named WireGuard tunnel service is installed.
    /// The query uses the Windows system copy of sc.exe, never PATH lookup.
    #[cfg(windows)]
    pub fn tunnel_service_exists(&self, tunnel_name: &str) -> Result<bool, WireGuardError> {
        use std::fs;
        use std::os::windows::fs::MetadataExt;
        use std::process::Command;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        validate_tunnel_name(tunnel_name)?;
        let system_root =
            std::env::var_os("SystemRoot").ok_or(WireGuardError::ServiceManagerMissing)?;
        let sc_exe = PathBuf::from(system_root).join("System32").join("sc.exe");
        let metadata =
            fs::symlink_metadata(&sc_exe).map_err(|_| WireGuardError::ServiceManagerMissing)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_file() {
            return Err(WireGuardError::ServiceManagerReparsePoint);
        }
        let service_name = format!("WireGuardTunnel${tunnel_name}");
        let output = Command::new(sc_exe)
            .arg("query")
            .arg(service_name)
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;
        if output.status.success() {
            Ok(true)
        } else if output.status.code() == Some(1060) {
            Ok(false)
        } else {
            Err(WireGuardError::CommandFailed {
                tool: "sc.exe",
                exit_code: output.status.code(),
            })
        }
    }

    #[cfg(not(windows))]
    pub fn tunnel_service_exists(&self, _tunnel_name: &str) -> Result<bool, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Stop and uninstall a tunnel service. Removal is idempotent when the
    /// service is already absent; its encrypted configuration is removed only
    /// after the service manager confirms it is stopped.
    #[cfg(windows)]
    pub fn uninstall_tunnel_service(&self, tunnel_name: &str) -> Result<(), WireGuardError> {
        use std::process::Command;

        validate_tunnel_name(tunnel_name)?;
        if !self.tunnel_service_exists(tunnel_name)? {
            return Ok(());
        }
        let output = Command::new(&self.wireguard_exe)
            .arg("/uninstalltunnelservice")
            .arg(tunnel_name)
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;

        if !output.status.success() {
            return Err(WireGuardError::CommandFailed {
                tool: "wireguard.exe",
                exit_code: output.status.code(),
            });
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn uninstall_tunnel_service(&self, _tunnel_name: &str) -> Result<(), WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Inspect the active tunnel's single-peer full-tunnel routes, local
    /// interface public key, and recent handshake from the expected gateway.
    #[cfg(windows)]
    pub fn inspect_full_tunnel(
        &self,
        tunnel_name: &str,
        expected_peer_public_key: &str,
        now_unix_secs: u64,
        maximum_age_secs: u64,
    ) -> Result<FullTunnelEvidence, WireGuardError> {
        use std::process::Command;

        validate_tunnel_name(tunnel_name)?;
        let allowed_output = Command::new(&self.wg_exe)
            .arg("show")
            .arg(tunnel_name)
            .arg("allowed-ips")
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;
        if !allowed_output.status.success() {
            return Err(WireGuardError::CommandFailed {
                tool: "wg.exe",
                exit_code: allowed_output.status.code(),
            });
        }
        if allowed_output.stdout.len() > MAX_HANDSHAKE_OUTPUT_BYTES {
            return Err(WireGuardError::OutputTooLarge);
        }
        let allowed_text = std::str::from_utf8(&allowed_output.stdout)
            .map_err(|_| WireGuardError::InvalidHandshakeOutput)?;
        let allowed_ips = verify_full_tunnel_allowed_ips(allowed_text, expected_peer_public_key)?;

        let interface_output = Command::new(&self.wg_exe)
            .arg("show")
            .arg(tunnel_name)
            .arg("public-key")
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;
        if !interface_output.status.success() {
            return Err(WireGuardError::CommandFailed {
                tool: "wg.exe",
                exit_code: interface_output.status.code(),
            });
        }
        if interface_output.stdout.len() > 128 {
            return Err(WireGuardError::OutputTooLarge);
        }
        let interface_text = std::str::from_utf8(&interface_output.stdout)
            .map_err(|_| WireGuardError::InvalidPublicKeyOutput)?;
        let interface_public_key = PublicKey::from_base64(interface_text.trim())
            .map_err(|_| WireGuardError::InvalidPublicKeyOutput)?
            .to_base64();

        let handshake = self.verify_peer_handshake(
            tunnel_name,
            expected_peer_public_key,
            now_unix_secs,
            maximum_age_secs,
        )?;

        Ok(FullTunnelEvidence {
            interface_public_key,
            peer_public_key: handshake.public_key,
            allowed_ips,
            last_handshake_unix_secs: handshake.last_handshake_unix_secs,
        })
    }

    #[cfg(not(windows))]
    pub fn inspect_full_tunnel(
        &self,
        _tunnel_name: &str,
        _expected_peer_public_key: &str,
        _now_unix_secs: u64,
        _maximum_age_secs: u64,
    ) -> Result<FullTunnelEvidence, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Verify that the active interface key matches the private key held by
    /// the local FREEDOM service.
    #[cfg(windows)]
    pub fn verify_full_tunnel(
        &self,
        tunnel_name: &str,
        expected_peer_public_key: &str,
        expected_interface_public_key: &str,
        now_unix_secs: u64,
        maximum_age_secs: u64,
    ) -> Result<FullTunnelEvidence, WireGuardError> {
        let evidence = self.inspect_full_tunnel(
            tunnel_name,
            expected_peer_public_key,
            now_unix_secs,
            maximum_age_secs,
        )?;
        if evidence.interface_public_key != expected_interface_public_key {
            return Err(WireGuardError::InterfaceIdentityMismatch);
        }
        Ok(evidence)
    }

    #[cfg(not(windows))]
    pub fn verify_full_tunnel(
        &self,
        _tunnel_name: &str,
        _expected_peer_public_key: &str,
        _expected_interface_public_key: &str,
        _now_unix_secs: u64,
        _maximum_age_secs: u64,
    ) -> Result<FullTunnelEvidence, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }

    /// Confirm that the expected peer has a recent handshake. This verifies
    /// peer configuration and handshake freshness only; it does not verify
    /// routes, DNS, firewall policy, or leak protection.
    #[cfg(windows)]
    pub fn verify_peer_handshake(
        &self,
        tunnel_name: &str,
        expected_public_key: &str,
        now_unix_secs: u64,
        maximum_age_secs: u64,
    ) -> Result<HandshakeEvidence, WireGuardError> {
        use std::process::Command;

        validate_tunnel_name(tunnel_name)?;
        let output = Command::new(&self.wg_exe)
            .arg("show")
            .arg(tunnel_name)
            .arg("latest-handshakes")
            .output()
            .map_err(|error| WireGuardError::Io(error.to_string()))?;

        if !output.status.success() {
            return Err(WireGuardError::CommandFailed {
                tool: "wg.exe",
                exit_code: output.status.code(),
            });
        }
        if output.stdout.len() > MAX_HANDSHAKE_OUTPUT_BYTES {
            return Err(WireGuardError::OutputTooLarge);
        }

        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| WireGuardError::InvalidHandshakeOutput)?;
        verify_peer_handshake(text, expected_public_key, now_unix_secs, maximum_age_secs)
    }

    #[cfg(not(windows))]
    pub fn verify_peer_handshake(
        &self,
        _tunnel_name: &str,
        _expected_public_key: &str,
        _now_unix_secs: u64,
        _maximum_age_secs: u64,
    ) -> Result<HandshakeEvidence, WireGuardError> {
        Err(WireGuardError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
fn protected_config_directory() -> Result<PathBuf, WireGuardError> {
    use std::fs;
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let app_directory = program_data.join("FREEDOM");
    let config_directory = app_directory.join("Configurations");

    for directory in [&program_data, &app_directory, &config_directory] {
        let metadata =
            fs::symlink_metadata(directory).map_err(|_| WireGuardError::InvalidConfigPath)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_dir() {
            return Err(WireGuardError::InvalidConfigPath);
        }
    }

    fs::canonicalize(&config_directory).map_err(|_| WireGuardError::InvalidConfigPath)
}

pub fn verify_full_tunnel_allowed_ips(
    output: &str,
    expected_public_key: &str,
) -> Result<Vec<String>, WireGuardError> {
    if output.len() > MAX_HANDSHAKE_OUTPUT_BYTES {
        return Err(WireGuardError::OutputTooLarge);
    }

    let mut lines = output.lines();
    let line = lines.next().ok_or(WireGuardError::PeerNotConfigured)?;
    if lines.next().is_some() {
        return Err(WireGuardError::InvalidAllowedIps);
    }

    let (public_key, allowed_text) = line
        .split_once('\t')
        .or_else(|| line.split_once(' '))
        .ok_or(WireGuardError::InvalidHandshakeOutput)?;
    if public_key != expected_public_key {
        return Err(WireGuardError::PeerNotConfigured);
    }

    let mut allowed_ips = allowed_text
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    allowed_ips.sort();

    let mut expected = vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()];
    expected.sort();
    if allowed_ips != expected {
        return Err(WireGuardError::InvalidAllowedIps);
    }
    Ok(allowed_ips)
}

pub fn verify_peer_handshake(
    output: &str,
    expected_public_key: &str,
    now_unix_secs: u64,
    maximum_age_secs: u64,
) -> Result<HandshakeEvidence, WireGuardError> {
    if output.len() > MAX_HANDSHAKE_OUTPUT_BYTES {
        return Err(WireGuardError::OutputTooLarge);
    }

    let mut found = None;
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let public_key = fields
            .next()
            .ok_or(WireGuardError::InvalidHandshakeOutput)?;
        let timestamp = fields
            .next()
            .ok_or(WireGuardError::InvalidHandshakeOutput)?;
        if fields.next().is_some() || public_key.is_empty() {
            return Err(WireGuardError::InvalidHandshakeOutput);
        }
        let timestamp = timestamp
            .parse::<u64>()
            .map_err(|_| WireGuardError::InvalidHandshakeOutput)?;

        if public_key == expected_public_key {
            if found.is_some() {
                return Err(WireGuardError::InvalidHandshakeOutput);
            }
            found = Some(HandshakeEvidence {
                public_key: public_key.to_owned(),
                last_handshake_unix_secs: timestamp,
            });
        }
    }

    let evidence = found.ok_or(WireGuardError::PeerNotConfigured)?;
    if evidence.last_handshake_unix_secs == 0 {
        return Err(WireGuardError::HandshakeMissing);
    }
    if evidence.last_handshake_unix_secs > now_unix_secs {
        return Err(WireGuardError::HandshakeFromFuture);
    }

    let age_secs = now_unix_secs - evidence.last_handshake_unix_secs;
    if age_secs > maximum_age_secs {
        return Err(WireGuardError::HandshakeStale {
            age_secs,
            maximum_age_secs,
        });
    }
    Ok(evidence)
}

#[cfg(any(windows, test))]
fn validate_tunnel_name(name: &str) -> Result<(), WireGuardError> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(WireGuardError::InvalidTunnelName);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn tunnel_name_from_config_path(path: &Path) -> Result<String, WireGuardError> {
    if !path.is_absolute() {
        return Err(WireGuardError::InvalidConfigPath);
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(WireGuardError::InvalidConfigPath);
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(WireGuardError::InvalidConfigPath)?;
    let name = file_name
        .strip_suffix(".conf.dpapi")
        .ok_or(WireGuardError::InvalidConfigPath)?;
    validate_tunnel_name(name)?;
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const PEER_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    #[test]
    fn accepts_exact_full_tunnel_routes_for_one_peer() {
        let output = format!("{PEER_A}\t0.0.0.0/0, ::/0\n");
        assert_eq!(
            verify_full_tunnel_allowed_ips(&output, PEER_A).unwrap(),
            vec!["0.0.0.0/0", "::/0"]
        );
    }

    #[test]
    fn rejects_missing_ipv6_default_route() {
        let output = format!("{PEER_A}\t0.0.0.0/0\n");
        assert_eq!(
            verify_full_tunnel_allowed_ips(&output, PEER_A),
            Err(WireGuardError::InvalidAllowedIps)
        );
    }

    #[test]
    fn rejects_multiple_peers_for_native_kill_switch_assumption() {
        let output = format!("{PEER_A}\t0.0.0.0/0, ::/0\n{PEER_B}\t10.0.0.0/8\n");
        assert_eq!(
            verify_full_tunnel_allowed_ips(&output, PEER_A),
            Err(WireGuardError::InvalidAllowedIps)
        );
    }

    #[test]
    fn rejects_allowed_ips_for_wrong_peer() {
        let output = format!("{PEER_B}\t0.0.0.0/0, ::/0\n");
        assert_eq!(
            verify_full_tunnel_allowed_ips(&output, PEER_A),
            Err(WireGuardError::PeerNotConfigured)
        );
    }

    #[test]
    fn accepts_recent_handshake_for_expected_peer() {
        let output = format!("{PEER_A}\t990\n{PEER_B}\t995\n");
        let evidence = verify_peer_handshake(&output, PEER_B, 1000, 30).unwrap();
        assert_eq!(evidence.public_key, PEER_B);
        assert_eq!(evidence.last_handshake_unix_secs, 995);
    }

    #[test]
    fn rejects_peer_not_in_tunnel() {
        assert_eq!(
            verify_peer_handshake(&format!("{PEER_A}\t990\n"), PEER_B, 1000, 30),
            Err(WireGuardError::PeerNotConfigured)
        );
    }

    #[test]
    fn rejects_missing_handshake() {
        assert_eq!(
            verify_peer_handshake(&format!("{PEER_B}\t0\n"), PEER_B, 1000, 30),
            Err(WireGuardError::HandshakeMissing)
        );
    }

    #[test]
    fn rejects_stale_handshake() {
        assert_eq!(
            verify_peer_handshake(&format!("{PEER_B}\t900\n"), PEER_B, 1000, 30),
            Err(WireGuardError::HandshakeStale {
                age_secs: 100,
                maximum_age_secs: 30
            })
        );
    }

    #[test]
    fn rejects_future_handshake_timestamp() {
        assert_eq!(
            verify_peer_handshake(&format!("{PEER_B}\t1001\n"), PEER_B, 1000, 30),
            Err(WireGuardError::HandshakeFromFuture)
        );
    }

    #[test]
    fn rejects_malformed_handshake_output() {
        assert_eq!(
            verify_peer_handshake("not-a-valid-row\n", PEER_B, 1000, 30),
            Err(WireGuardError::InvalidHandshakeOutput)
        );
    }

    #[test]
    fn rejects_oversized_handshake_output() {
        let oversized = "x".repeat(MAX_HANDSHAKE_OUTPUT_BYTES + 1);
        assert_eq!(
            verify_peer_handshake(&oversized, PEER_B, 1000, 30),
            Err(WireGuardError::OutputTooLarge)
        );
    }

    #[test]
    fn tunnel_name_is_extracted_only_from_dpapi_config_name() {
        assert_eq!(
            tunnel_name_from_config_path(Path::new(r"C:\ProgramData\FREEDOM\freedom.conf.dpapi"))
                .unwrap(),
            "freedom"
        );
        assert_eq!(
            tunnel_name_from_config_path(Path::new(r"C:\ProgramData\FREEDOM\..\evil.conf.dpapi")),
            Err(WireGuardError::InvalidConfigPath)
        );
        assert_eq!(
            tunnel_name_from_config_path(Path::new("freedom.conf.dpapi")),
            Err(WireGuardError::InvalidConfigPath)
        );
    }

    #[test]
    fn rejects_invalid_tunnel_names() {
        assert_eq!(
            validate_tunnel_name("../freedom"),
            Err(WireGuardError::InvalidTunnelName)
        );
    }
}
