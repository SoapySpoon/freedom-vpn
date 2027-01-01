#![forbid(unsafe_code)]

//! Windows tunnel lifecycle coordinator.
//!
//! This component generates a full-tunnel WireGuard config, stores it as an
//! ACL-restricted DPAPI blob, installs the official WireGuard tunnel service,
//! and waits for a recent handshake from the expected gateway peer.
//!
//! It enables a persistent Windows Firewall outbound block before tunnel
//! startup, installs the WireGuard tunnel service, verifies the single-peer
//! full-tunnel routes and recent peer handshake, then allows traffic only on
//! the tunnel interface. It does not independently verify route installation,
//! DNS behavior, or end-to-end IPv4/IPv6 leak protection; those remain release
//! gates and require real-machine testing.

use freedom_directory::{DirectoryError, VerifiedDirectory};
use freedom_provisioning::{LeaseError, VerifiedClientLease};
use freedom_secrets::{KeyPair, PrivateKey};
use freedom_windows_firewall::FirewallError;
#[cfg(windows)]
use freedom_windows_firewall::FirewallGuard;
#[cfg(windows)]
use freedom_windows_storage::ProtectedConfigStore;
use freedom_windows_storage::StoreError;
use freedom_windows_wireguard::{FullTunnelEvidence, WireGuardError};
#[cfg(windows)]
use freedom_windows_wireguard::{WireGuardCli, DEFAULT_MAX_HANDSHAKE_AGE_SECS};
#[cfg(windows)]
use freedom_wireguard_config::generate;
use freedom_wireguard_config::WireGuardConfigError;
use std::fmt;
use zeroize::Zeroizing;

pub const DEFAULT_TUNNEL_NAME: &str = "freedom";
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    UnsupportedPlatform,
    Directory(DirectoryError),
    Lease(LeaseError),
    ClientKeyMismatch,
    GatewayNotFound,
    InvalidWireGuardConfiguration(WireGuardConfigError),
    Storage(StoreError),
    Firewall(FirewallError),
    WireGuard(WireGuardError),
    ClockUnavailable,
    HandshakeTimeout,
    CleanupFailed,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => formatter.write_str("Windows tunnel runtime is only available on Windows"),
            Self::Directory(error) => write!(formatter, "gateway directory verification failed: {error:?}"),
            Self::Lease(error) => write!(formatter, "client provisioning lease verification failed: {error:?}"),
            Self::ClientKeyMismatch => formatter.write_str("local WireGuard client key does not match the signed provisioning lease"),
            Self::GatewayNotFound => formatter.write_str("selected gateway is not in the validated directory"),
            Self::InvalidWireGuardConfiguration(error) => write!(formatter, "invalid WireGuard configuration: {error:?}"),
            Self::Storage(error) => write!(formatter, "protected configuration storage failed: {error}"),
            Self::Firewall(error) => write!(formatter, "persistent firewall guard failed: {error}"),
            Self::WireGuard(error) => write!(formatter, "WireGuard operation failed: {error}"),
            Self::ClockUnavailable => formatter.write_str("system clock is before the Unix epoch"),
            Self::HandshakeTimeout => formatter.write_str("gateway handshake did not become ready before timeout"),
            Self::CleanupFailed => formatter.write_str("tunnel cleanup failed; firewall may remain blocked and protected state was retained for recovery"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<DirectoryError> for RuntimeError {
    fn from(error: DirectoryError) -> Self {
        Self::Directory(error)
    }
}

impl From<LeaseError> for RuntimeError {
    fn from(error: LeaseError) -> Self {
        Self::Lease(error)
    }
}

impl From<StoreError> for RuntimeError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

impl From<FirewallError> for RuntimeError {
    fn from(error: FirewallError) -> Self {
        Self::Firewall(error)
    }
}

impl From<WireGuardError> for RuntimeError {
    fn from(error: WireGuardError) -> Self {
        Self::WireGuard(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelHandle {
    tunnel_name: String,
    gateway_id: String,
    handshake: FullTunnelEvidence,
}

impl TunnelHandle {
    pub fn tunnel_name(&self) -> &str {
        &self.tunnel_name
    }

    pub fn gateway_id(&self) -> &str {
        &self.gateway_id
    }

    pub fn handshake(&self) -> &FullTunnelEvidence {
        &self.handshake
    }
}

#[cfg(windows)]
pub struct TunnelManager {
    cli: WireGuardCli,
    store: ProtectedConfigStore,
    firewall: FirewallGuard,
}

#[cfg(windows)]
impl TunnelManager {
    /// Must be constructed by the Local System service account.
    pub fn new() -> Result<Self, RuntimeError> {
        let cli = WireGuardCli::discover()?;
        let store = ProtectedConfigStore::new()?;
        let firewall = FirewallGuard::new()?;
        Ok(Self {
            cli,
            store,
            firewall,
        })
    }

    /// Verify a signed gateway directory against the caller-supplied pinned
    /// trust root and persist its sequence before returning it for use.
    pub fn verify_directory(
        &self,
        envelope_json: &str,
        trusted_root_public_key: &[u8; 32],
    ) -> Result<VerifiedDirectory, RuntimeError> {
        // Accept the current sequence again after restart, but never accept
        // a lower sequence. The directory expiry check prevents stale replay.
        let minimum_sequence = self.store.load_directory_sequence()?.max(1);
        let verified = VerifiedDirectory::verify(
            envelope_json,
            trusted_root_public_key,
            unix_time_now()?,
            minimum_sequence,
        )?;
        self.store.save_directory_sequence(verified.sequence())?;
        Ok(verified)
    }

    /// Verify a control-plane lease against the pinned provisioning key,
    /// the verified gateway directory, and the local client public key.
    /// Persist its per-client sequence before returning it to the caller.
    pub fn verify_lease(
        &self,
        envelope_json: &str,
        trusted_provisioning_key: &[u8; 32],
        directory: &VerifiedDirectory,
        client_public_key: &str,
    ) -> Result<VerifiedClientLease, RuntimeError> {
        let minimum_sequence = self.store.load_lease_sequence(client_public_key)?.max(1);
        let verified = VerifiedClientLease::verify(
            envelope_json,
            trusted_provisioning_key,
            unix_time_now()?,
            minimum_sequence,
            client_public_key,
            directory,
        )?;
        self.store
            .save_lease_sequence(client_public_key, verified.sequence())?;
        Ok(verified)
    }

    /// Verify a lease against the public key derived from a locally held
    /// private key, avoiding caller-supplied key identity.
    pub fn verify_lease_for_private_key(
        &self,
        envelope_json: &str,
        trusted_provisioning_key: &[u8; 32],
        directory: &VerifiedDirectory,
        private_key: &PrivateKey,
    ) -> Result<VerifiedClientLease, RuntimeError> {
        let client_public_key = self.cli.public_key_for_private(private_key)?.to_base64();
        self.verify_lease(
            envelope_json,
            trusted_provisioning_key,
            directory,
            &client_public_key,
        )
    }

    /// Generate a client keypair using the installed official wg.exe tool.
    /// The private key is returned only in a zeroizing, non-printable wrapper.
    pub fn generate_keypair(&self) -> Result<KeyPair, RuntimeError> {
        self.cli.generate_keypair().map_err(RuntimeError::WireGuard)
    }

    /// Load the stable client identity or create and persist it on first use.
    pub fn load_or_create_client_keypair(&self) -> Result<KeyPair, RuntimeError> {
        match self.store.load_client_private_key() {
            Ok(private_key) => {
                let public_key = self.cli.public_key_for_private(&private_key)?;
                Ok(KeyPair::new(private_key, public_key))
            }
            Err(StoreError::SecretMissing) => {
                let keypair = self.generate_keypair()?;
                self.store.save_client_private_key(keypair.private_key())?;
                Ok(keypair)
            }
            Err(error) => Err(RuntimeError::Storage(error)),
        }
    }

    pub fn load_registration_token(&self) -> Result<Option<Zeroizing<String>>, RuntimeError> {
        match self.store.load_registration_token() {
            Ok(token) => Ok(Some(token)),
            Err(StoreError::SecretMissing) => Ok(None),
            Err(error) => Err(RuntimeError::Storage(error)),
        }
    }

    pub fn save_registration_token(&self, token: &str) -> Result<(), RuntimeError> {
        self.store
            .save_registration_token(token)
            .map_err(RuntimeError::Storage)
    }

    pub fn remove_registration_token(&self) -> Result<(), RuntimeError> {
        self.store
            .remove_registration_token()
            .map_err(RuntimeError::Storage)
    }

    pub fn load_bootstrap_config(&self) -> Result<String, RuntimeError> {
        self.store
            .load_bootstrap_config()
            .map_err(RuntimeError::Storage)
    }

    /// Enable persistent outbound blocking, start the official WireGuard
    /// tunnel service, verify full-tunnel routes and a recent gateway
    /// handshake, then permit traffic on the tunnel interface.
    pub fn start(
        &self,
        directory: &VerifiedDirectory,
        lease: &VerifiedClientLease,
        private_key: &PrivateKey,
        mtu: u16,
    ) -> Result<TunnelHandle, RuntimeError> {
        let gateway_id = lease.gateway_id();
        let client = directory.client_config(gateway_id)?;
        let gateway = client
            .default_gateway()
            .ok_or(RuntimeError::GatewayNotFound)?;
        if unix_time_now()? >= lease.expires_at() {
            self.firewall
                .enable(&gateway.endpoint, self.cli.wireguard_executable())?;
            return Err(RuntimeError::Lease(LeaseError::Expired));
        }
        let client_public_key = self.cli.public_key_for_private(private_key)?.to_base64();
        if client_public_key != lease.client_public_key() {
            return Err(RuntimeError::ClientKeyMismatch);
        }
        let interface_addresses = lease.interface_addresses();
        let config = generate(&client, gateway_id, private_key, &interface_addresses, mtu)
            .map_err(RuntimeError::InvalidWireGuardConfiguration)?;
        self.firewall
            .enable(&gateway.endpoint, self.cli.wireguard_executable())?;

        let config_path = match self
            .store
            .write_wireguard_config(DEFAULT_TUNNEL_NAME, &config)
        {
            Ok(path) => path,
            Err(StoreError::ConfigAlreadyExists) => {
                // Reuse a previously installed tunnel only if its active
                // peer, full-tunnel routes, and handshake match this request.
                if let Ok(handshake) = self.cli.verify_full_tunnel(
                    DEFAULT_TUNNEL_NAME,
                    &gateway.public_key,
                    &client_public_key,
                    unix_time_now()?,
                    DEFAULT_MAX_HANDSHAKE_AGE_SECS,
                ) {
                    if let Err(error) = self.firewall.allow_tunnel_interface(DEFAULT_TUNNEL_NAME) {
                        if self.cleanup_failed_start().is_err() {
                            return Err(RuntimeError::CleanupFailed);
                        }
                        return Err(RuntimeError::Firewall(error));
                    }
                    if let Err(error) = self.firewall.verify() {
                        if self.cleanup_failed_start().is_err() {
                            return Err(RuntimeError::CleanupFailed);
                        }
                        return Err(RuntimeError::Firewall(error));
                    }
                    return Ok(TunnelHandle {
                        tunnel_name: DEFAULT_TUNNEL_NAME.to_owned(),
                        gateway_id: gateway.id.clone(),
                        handshake,
                    });
                }

                // A stale or mismatched tunnel must be stopped before its
                // protected config is replaced. The outbound block remains
                // active throughout this gateway-switch operation.
                self.cli
                    .uninstall_tunnel_service(DEFAULT_TUNNEL_NAME)
                    .map_err(|_| RuntimeError::CleanupFailed)?;
                self.store.remove_config(DEFAULT_TUNNEL_NAME)?;
                self.store
                    .write_wireguard_config(DEFAULT_TUNNEL_NAME, &config)?
            }
            Err(error) => {
                // Do not restore the original firewall policy while service
                // state may be ambiguous.
                return Err(RuntimeError::Storage(error));
            }
        };

        // If installation fails, attempt an orderly uninstall before
        // restoring the original firewall policy. If service state is
        // ambiguous, keep the persistent outbound block in place.
        if let Err(error) = self.cli.install_tunnel_service(&config_path) {
            if self.cleanup_failed_start().is_err() {
                return Err(RuntimeError::CleanupFailed);
            }
            return Err(RuntimeError::WireGuard(error));
        }

        for _ in 0..DEFAULT_HANDSHAKE_TIMEOUT_SECS {
            let now = match unix_time_now() {
                Ok(now) => now,
                Err(error) => {
                    if self.cleanup_failed_start().is_err() {
                        return Err(RuntimeError::CleanupFailed);
                    }
                    return Err(error);
                }
            };
            match self.cli.verify_full_tunnel(
                DEFAULT_TUNNEL_NAME,
                &gateway.public_key,
                &client_public_key,
                now,
                DEFAULT_MAX_HANDSHAKE_AGE_SECS,
            ) {
                Ok(handshake) => {
                    if let Err(error) = self.firewall.allow_tunnel_interface(DEFAULT_TUNNEL_NAME) {
                        if self.cleanup_failed_start().is_err() {
                            return Err(RuntimeError::CleanupFailed);
                        }
                        return Err(RuntimeError::Firewall(error));
                    }
                    if let Err(error) = self.firewall.verify() {
                        if self.cleanup_failed_start().is_err() {
                            return Err(RuntimeError::CleanupFailed);
                        }
                        return Err(RuntimeError::Firewall(error));
                    }
                    return Ok(TunnelHandle {
                        tunnel_name: DEFAULT_TUNNEL_NAME.to_owned(),
                        gateway_id: gateway.id.clone(),
                        handshake,
                    });
                }
                Err(error) if is_transient_handshake_error(&error) => {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                Err(error) => {
                    if self.cleanup_failed_start().is_err() {
                        return Err(RuntimeError::CleanupFailed);
                    }
                    return Err(RuntimeError::WireGuard(error));
                }
            }
        }

        if self.cleanup_failed_start().is_err() {
            return Err(RuntimeError::CleanupFailed);
        }
        Err(RuntimeError::HandshakeTimeout)
    }

    /// Restart or repair the tunnel using the private key recovered from
    /// the Local System DPAPI-protected WireGuard configuration.
    pub fn start_with_stored_key(
        &self,
        directory: &VerifiedDirectory,
        lease: &VerifiedClientLease,
        mtu: u16,
    ) -> Result<TunnelHandle, RuntimeError> {
        let private_key = self.store.read_wireguard_private_key(DEFAULT_TUNNEL_NAME)?;
        self.start(directory, lease, &private_key, mtu)
    }

    /// Resume management of an already installed tunnel after a FREEDOM
    /// service restart or machine reboot. The WireGuard tunnel service keeps
    /// the private key; this path needs only the trusted gateway directory.
    pub fn resume(
        &self,
        directory: &VerifiedDirectory,
        lease: &VerifiedClientLease,
    ) -> Result<TunnelHandle, RuntimeError> {
        let gateway_id = lease.gateway_id();
        let client = directory.client_config(gateway_id)?;
        let gateway = client
            .default_gateway()
            .ok_or(RuntimeError::GatewayNotFound)?;

        self.firewall
            .enable(&gateway.endpoint, self.cli.wireguard_executable())?;
        if unix_time_now()? >= lease.expires_at() {
            return Err(RuntimeError::Lease(LeaseError::Expired));
        }
        let mut evidence = None;
        for _ in 0..DEFAULT_HANDSHAKE_TIMEOUT_SECS {
            let now = unix_time_now()?;
            match self.cli.inspect_full_tunnel(
                DEFAULT_TUNNEL_NAME,
                &gateway.public_key,
                now,
                DEFAULT_MAX_HANDSHAKE_AGE_SECS,
            ) {
                Ok(verified) => {
                    evidence = Some(verified);
                    break;
                }
                Err(error) if is_transient_handshake_error(&error) => {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                Err(error) => return Err(RuntimeError::WireGuard(error)),
            }
        }
        let evidence = evidence.ok_or(RuntimeError::HandshakeTimeout)?;
        if evidence.interface_public_key != lease.client_public_key() {
            return Err(RuntimeError::ClientKeyMismatch);
        }
        self.firewall.allow_tunnel_interface(DEFAULT_TUNNEL_NAME)?;
        self.firewall.verify()?;

        Ok(TunnelHandle {
            tunnel_name: DEFAULT_TUNNEL_NAME.to_owned(),
            gateway_id: gateway.id.clone(),
            handshake: evidence,
        })
    }

    /// Stop the tunnel service before deleting its encrypted configuration.
    pub fn stop(&self, handle: &TunnelHandle) -> Result<(), RuntimeError> {
        self.cli.uninstall_tunnel_service(&handle.tunnel_name)?;
        self.store.remove_config(&handle.tunnel_name)?;
        self.firewall.restore()?;
        Ok(())
    }

    fn cleanup_failed_start(&self) -> Result<(), RuntimeError> {
        self.cli.uninstall_tunnel_service(DEFAULT_TUNNEL_NAME)?;
        self.store.remove_config(DEFAULT_TUNNEL_NAME)?;
        self.firewall.restore()?;
        Ok(())
    }
}

#[cfg(windows)]
fn is_transient_handshake_error(error: &WireGuardError) -> bool {
    matches!(
        error,
        WireGuardError::PeerNotConfigured
            | WireGuardError::HandshakeMissing
            | WireGuardError::HandshakeStale { .. }
            | WireGuardError::CommandFailed { .. }
    )
}

#[cfg(windows)]
fn unix_time_now() -> Result<u64, RuntimeError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| RuntimeError::ClockUnavailable)
}

#[cfg(not(windows))]
pub struct TunnelManager;

#[cfg(not(windows))]
impl TunnelManager {
    pub fn new() -> Result<Self, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn verify_directory(
        &self,
        _envelope_json: &str,
        _trusted_root_public_key: &[u8; 32],
    ) -> Result<VerifiedDirectory, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn generate_keypair(&self) -> Result<KeyPair, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn load_or_create_client_keypair(&self) -> Result<KeyPair, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
    pub fn load_registration_token(&self) -> Result<Option<Zeroizing<String>>, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
    pub fn save_registration_token(&self, _token: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
    pub fn remove_registration_token(&self) -> Result<(), RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
    pub fn load_bootstrap_config(&self) -> Result<String, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
    pub fn verify_lease_for_private_key(
        &self,
        _envelope_json: &str,
        _trusted_provisioning_key: &[u8; 32],
        _directory: &VerifiedDirectory,
        _private_key: &PrivateKey,
    ) -> Result<VerifiedClientLease, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn verify_lease(
        &self,
        _envelope_json: &str,
        _trusted_provisioning_key: &[u8; 32],
        _directory: &VerifiedDirectory,
        _client_public_key: &str,
    ) -> Result<VerifiedClientLease, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn start(
        &self,
        _directory: &VerifiedDirectory,
        _lease: &VerifiedClientLease,
        _private_key: &PrivateKey,
        _mtu: u16,
    ) -> Result<TunnelHandle, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn start_with_stored_key(
        &self,
        _directory: &VerifiedDirectory,
        _lease: &VerifiedClientLease,
        _mtu: u16,
    ) -> Result<TunnelHandle, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn resume(
        &self,
        _directory: &VerifiedDirectory,
        _lease: &VerifiedClientLease,
    ) -> Result<TunnelHandle, RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }

    pub fn stop(&self, _handle: &TunnelHandle) -> Result<(), RuntimeError> {
        Err(RuntimeError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_name_is_fixed_and_not_derived_from_untrusted_gateway_data() {
        assert_eq!(DEFAULT_TUNNEL_NAME, "freedom");
        assert!(DEFAULT_TUNNEL_NAME
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
    }

    #[cfg(not(windows))]
    #[test]
    fn runtime_is_unavailable_off_windows() {
        assert!(matches!(
            TunnelManager::new(),
            Err(RuntimeError::UnsupportedPlatform)
        ));
    }
}
