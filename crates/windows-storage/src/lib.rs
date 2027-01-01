#![forbid(unsafe_code)]

//! Protected storage for WireGuard-compatible DPAPI configuration blobs.
//!
//! On Windows, the store creates a ProgramData directory with a protected
//! DACL granting access only to Local System and Built-in Administrators.
//! It writes encrypted .conf.dpapi blobs only; plaintext is never written by
//! this crate. The caller must run as Local System for DPAPI compatibility
//! with the official WireGuard tunnel service.

use freedom_secrets::{PrivateKey, PrivateKeyError};
use freedom_windows_dpapi::DpapiError;
#[cfg(windows)]
use freedom_windows_dpapi::{protect_for_wireguard, unprotect_for_wireguard, MAX_ENCRYPTED_BYTES};
use freedom_wireguard_config::WireGuardConfig;
use std::fmt;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    UnsupportedPlatform,
    InvalidProgramDataPath,
    InvalidTunnelName,
    ReparsePoint,
    Io(String),
    AclCommandFailed(Option<i32>),
    ConfigAlreadyExists,
    ConfigMissing,
    ConfigTooLarge,
    SecretAlreadyExists,
    SecretMissing,
    SecretTooLarge,
    InvalidSecret,
    BootstrapConfigAlreadyExists,
    BootstrapConfigMissing,
    BootstrapConfigTooLarge,
    InvalidBootstrapConfig,
    ScriptTooLarge,
    DirectorySequenceRollback,
    InvalidDirectorySequence,
    LeaseSequenceRollback,
    InvalidLeaseSequence,
    LeaseKeyMismatch,
    InvalidWireGuardConfiguration,
    PrivateKey(PrivateKeyError),
    Dpapi(DpapiError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("protected config storage is Windows-only")
            }
            Self::InvalidProgramDataPath => formatter.write_str("invalid ProgramData path"),
            Self::InvalidTunnelName => formatter.write_str("invalid tunnel name"),
            Self::ReparsePoint => {
                formatter.write_str("reparse points are not allowed in protected storage")
            }
            Self::Io(message) => write!(formatter, "protected storage I/O failed: {message}"),
            Self::AclCommandFailed(code) => write!(
                formatter,
                "failed to apply protected ACL (exit code {code:?})"
            ),
            Self::ConfigAlreadyExists => {
                formatter.write_str("protected tunnel configuration already exists")
            }
            Self::ConfigMissing => {
                formatter.write_str("protected tunnel configuration does not exist")
            }
            Self::ConfigTooLarge => {
                formatter.write_str("protected tunnel configuration exceeds the size limit")
            }
            Self::SecretAlreadyExists => formatter.write_str("protected secret already exists"),
            Self::SecretMissing => formatter.write_str("protected secret does not exist"),
            Self::SecretTooLarge => formatter.write_str("protected secret exceeds the size limit"),
            Self::InvalidSecret => formatter.write_str("protected secret has an invalid format"),
            Self::BootstrapConfigAlreadyExists => {
                formatter.write_str("bootstrap configuration already exists")
            }
            Self::BootstrapConfigMissing => {
                formatter.write_str("bootstrap configuration is missing")
            }
            Self::BootstrapConfigTooLarge => {
                formatter.write_str("bootstrap configuration exceeds the size limit")
            }
            Self::InvalidBootstrapConfig => {
                formatter.write_str("bootstrap configuration is not valid UTF-8")
            }
            Self::ScriptTooLarge => {
                formatter.write_str("embedded firewall script exceeds the size limit")
            }
            Self::DirectorySequenceRollback => {
                formatter.write_str("gateway directory sequence rollback was rejected")
            }
            Self::InvalidDirectorySequence => {
                formatter.write_str("protected gateway directory sequence state is invalid")
            }
            Self::LeaseSequenceRollback => {
                formatter.write_str("client lease sequence rollback was rejected")
            }
            Self::InvalidLeaseSequence => {
                formatter.write_str("protected client lease sequence state is invalid")
            }
            Self::LeaseKeyMismatch => formatter
                .write_str("stored client lease sequence belongs to a different client key"),
            Self::InvalidWireGuardConfiguration => {
                formatter.write_str("stored WireGuard configuration is invalid")
            }
            Self::PrivateKey(_) => formatter.write_str("stored WireGuard private key is invalid"),
            Self::Dpapi(error) => write!(formatter, "DPAPI operation failed: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<DpapiError> for StoreError {
    fn from(error: DpapiError) -> Self {
        Self::Dpapi(error)
    }
}

#[cfg(any(windows, test))]
fn valid_registration_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (byte >= b'a' && byte <= b'f'))
}

#[cfg(any(windows, test))]
fn validate_tunnel_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty()
        || name.len() > freedom_windows_dpapi::MAX_TUNNEL_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(StoreError::InvalidTunnelName);
    }
    Ok(())
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::windows::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const SYSTEM_SID: &str = "*S-1-5-18:(OI)(CI)F";
    const ADMINISTRATORS_SID: &str = "*S-1-5-32-544:(OI)(CI)F";

    pub struct ProtectedConfigStore {
        directory: PathBuf,
    }

    impl ProtectedConfigStore {
        /// Create or secure the per-machine configuration directory.
        /// This must be called by the Local System service, not the UI.
        pub fn new() -> Result<Self, StoreError> {
            let program_data = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));

            if !program_data.is_absolute() {
                return Err(StoreError::InvalidProgramDataPath);
            }
            reject_reparse_point(&program_data)?;

            let app_directory = program_data.join("FREEDOM");
            ensure_directory(&app_directory)?;
            apply_restricted_acl(&app_directory)?;

            let directory = app_directory.join("Configurations");
            ensure_directory(&directory)?;
            apply_restricted_acl(&directory)?;

            Ok(Self { directory })
        }

        /// Encrypt and atomically create a new tunnel configuration file.
        /// Existing files are never overwritten implicitly.
        pub fn write_wireguard_config(
            &self,
            tunnel_name: &str,
            config: &WireGuardConfig,
        ) -> Result<PathBuf, StoreError> {
            self.write_config(tunnel_name, config.as_bytes())
        }

        fn write_config(
            &self,
            tunnel_name: &str,
            plaintext_config: &[u8],
        ) -> Result<PathBuf, StoreError> {
            validate_tunnel_name(tunnel_name)?;
            if plaintext_config.is_empty()
                || plaintext_config.len() > freedom_windows_dpapi::MAX_CONFIG_BYTES
            {
                return Err(StoreError::ConfigTooLarge);
            }

            let encrypted = protect_for_wireguard(plaintext_config, tunnel_name)?;
            if encrypted.len() > MAX_ENCRYPTED_BYTES {
                return Err(StoreError::ConfigTooLarge);
            }

            let path = self.config_path(tunnel_name)?;
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(StoreError::ConfigAlreadyExists);
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };

            if let Err(error) = file.write_all(&encrypted).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(StoreError::Io(error.to_string()));
            }

            Ok(path)
        }

        /// Read only the encrypted DPAPI blob. Plaintext decryption remains
        /// the responsibility of the privileged tunnel integration.
        pub fn read_encrypted_config(&self, tunnel_name: &str) -> Result<Vec<u8>, StoreError> {
            let path = self.config_path(tunnel_name)?;
            reject_reparse_point(&path)?;
            let metadata = fs::metadata(&path).map_err(map_not_found)?;
            if !metadata.is_file() || metadata.len() as usize > MAX_ENCRYPTED_BYTES {
                return Err(StoreError::ConfigTooLarge);
            }

            let file = File::open(&path).map_err(map_not_found)?;
            let mut encrypted = Vec::with_capacity(metadata.len() as usize);
            file.take((MAX_ENCRYPTED_BYTES + 1) as u64)
                .read_to_end(&mut encrypted)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            if encrypted.is_empty() || encrypted.len() > MAX_ENCRYPTED_BYTES {
                return Err(StoreError::ConfigTooLarge);
            }
            Ok(encrypted)
        }

        /// Install non-secret trust configuration in the ACL-restricted
        /// ProgramData directory. The service validates its schema before use.
        pub fn write_bootstrap_config(&self, contents: &str) -> Result<(), StoreError> {
            if contents.is_empty() || contents.len() > 8 * 1024 {
                return Err(StoreError::BootstrapConfigTooLarge);
            }
            let path = self.directory.join("bootstrap.json");
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(StoreError::BootstrapConfigAlreadyExists);
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if let Err(error) = file
                .write_all(contents.as_bytes())
                .and_then(|()| file.sync_all())
            {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(StoreError::Io(error.to_string()));
            }
            Ok(())
        }

        /// Read the bounded bootstrap file after rejecting reparse points.
        pub fn load_bootstrap_config(&self) -> Result<String, StoreError> {
            let path = self.directory.join("bootstrap.json");
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StoreError::BootstrapConfigMissing);
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(StoreError::ReparsePoint);
            }
            if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 8 * 1024 {
                return Err(StoreError::BootstrapConfigTooLarge);
            }
            let file = File::open(&path).map_err(|error| StoreError::Io(error.to_string()))?;
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            file.take(8 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            if bytes.is_empty() || bytes.len() > 8 * 1024 {
                return Err(StoreError::BootstrapConfigTooLarge);
            }
            String::from_utf8(bytes).map_err(|_| StoreError::InvalidBootstrapConfig)
        }

        pub fn remove_bootstrap_config(&self) -> Result<(), StoreError> {
            let path = self.directory.join("bootstrap.json");
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                    return Err(StoreError::ReparsePoint);
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StoreError::BootstrapConfigMissing);
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            }
            fs::remove_file(&path).map_err(|error| StoreError::Io(error.to_string()))
        }

        /// Persist the control-plane bearer token under Local System DPAPI.
        pub fn save_registration_token(&self, token: &str) -> Result<(), StoreError> {
            if !valid_registration_token(token) {
                return Err(StoreError::InvalidSecret);
            }
            self.write_secret_blob("registration-token", "FREEDOM-REG", token.as_bytes())
        }

        /// Load the registration token into zeroizing memory.
        pub fn load_registration_token(&self) -> Result<Zeroizing<String>, StoreError> {
            let encrypted = self.read_secret_blob("registration-token")?;
            let plaintext = unprotect_for_wireguard(&encrypted, "FREEDOM-REG")?;
            let token =
                String::from_utf8(plaintext.to_vec()).map_err(|_| StoreError::InvalidSecret)?;
            if !valid_registration_token(&token) {
                return Err(StoreError::InvalidSecret);
            }
            Ok(Zeroizing::new(token))
        }

        /// Persist the client private key before registration.
        pub fn save_client_private_key(&self, private_key: &PrivateKey) -> Result<(), StoreError> {
            private_key.with_base64(|encoded| {
                self.write_secret_blob("client-private-key", "FREEDOM-KEY", encoded.as_bytes())
            })
        }

        /// Recover the client private key into its zeroizing key wrapper.
        pub fn load_client_private_key(&self) -> Result<PrivateKey, StoreError> {
            let encrypted = self.read_secret_blob("client-private-key")?;
            let plaintext = unprotect_for_wireguard(&encrypted, "FREEDOM-KEY")?;
            let encoded = std::str::from_utf8(&plaintext).map_err(|_| StoreError::InvalidSecret)?;
            PrivateKey::from_base64(encoded).map_err(StoreError::PrivateKey)
        }

        pub fn remove_registration_token(&self) -> Result<(), StoreError> {
            self.remove_secret_blob("registration-token")
        }

        fn write_secret_blob(
            &self,
            name: &str,
            description: &str,
            plaintext: &[u8],
        ) -> Result<(), StoreError> {
            if plaintext.is_empty() || plaintext.len() > 1024 {
                return Err(StoreError::SecretTooLarge);
            }
            let encrypted = protect_for_wireguard(plaintext, description)?;
            if encrypted.len() > 4096 {
                return Err(StoreError::SecretTooLarge);
            }
            let path = self.directory.join(format!("{name}.dpapi"));
            let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(StoreError::SecretAlreadyExists)
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if let Err(error) = file.write_all(&encrypted).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(StoreError::Io(error.to_string()));
            }
            Ok(())
        }

        fn read_secret_blob(&self, name: &str) -> Result<Vec<u8>, StoreError> {
            let path = self.directory.join(format!("{name}.dpapi"));
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StoreError::SecretMissing)
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(StoreError::ReparsePoint);
            }
            if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 4096 {
                return Err(StoreError::SecretTooLarge);
            }
            let file = File::open(&path).map_err(|error| StoreError::Io(error.to_string()))?;
            let mut encrypted = Vec::with_capacity(metadata.len() as usize);
            file.take(4097)
                .read_to_end(&mut encrypted)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            if encrypted.is_empty() || encrypted.len() > 4096 {
                return Err(StoreError::SecretTooLarge);
            }
            Ok(encrypted)
        }

        fn remove_secret_blob(&self, name: &str) -> Result<(), StoreError> {
            let path = self.directory.join(format!("{name}.dpapi"));
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                    return Err(StoreError::ReparsePoint)
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(StoreError::SecretMissing)
                }
                Err(error) => return Err(StoreError::Io(error.to_string())),
            }
            fs::remove_file(&path).map_err(|error| StoreError::Io(error.to_string()))
        }

        /// Write the embedded, non-secret firewall control script into the
        /// ACL-restricted directory. Existing reparse points are rejected.
        pub fn write_firewall_script(&self, script: &str) -> Result<PathBuf, StoreError> {
            if script.is_empty() || script.len() > 128 * 1024 {
                return Err(StoreError::ScriptTooLarge);
            }
            let path = self.directory.join("FREEDOM-Firewall.ps1");
            if path.exists() {
                reject_reparse_point(&path)?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            file.write_all(script.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| StoreError::Io(error.to_string()))?;
            Ok(path)
        }

        /// Decrypt the protected WireGuard configuration under Local System
        /// and recover its private key into the non-printable zeroizing wrapper.
        /// The decrypted configuration buffer is zeroized when this method returns.
        pub fn read_wireguard_private_key(
            &self,
            tunnel_name: &str,
        ) -> Result<PrivateKey, StoreError> {
            let encrypted = self.read_encrypted_config(tunnel_name)?;
            let plaintext = unprotect_for_wireguard(&encrypted, tunnel_name)?;
            extract_private_key(&plaintext)
        }

        /// Location for the firewall script's protected recovery snapshot.
        pub fn firewall_state_path(&self) -> PathBuf {
            self.directory.join("firewall-state.json")
        }
        /// Load the highest gateway-directory sequence accepted by this
        /// Windows installation. Missing state is treated as first use;
        /// corrupt state is an error and must never silently reset to zero.
        pub fn load_directory_sequence(&self) -> Result<u64, StoreError> {
            let path = self.directory.join("directory-sequence.txt");
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(StoreError::ReparsePoint);
            }

            let file = File::open(&path).map_err(|error| StoreError::Io(error.to_string()))?;
            let mut bounded = file.take(65);
            let mut bytes = Vec::new();
            bounded
                .read_to_end(&mut bytes)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            if bytes.len() > 64 {
                return Err(StoreError::InvalidDirectorySequence);
            }
            let text =
                std::str::from_utf8(&bytes).map_err(|_| StoreError::InvalidDirectorySequence)?;
            let mut lines = text.lines();
            if lines.next() != Some("FREEDOM-DIRECTORY-SEQUENCE-V1") {
                return Err(StoreError::InvalidDirectorySequence);
            }
            let sequence = lines
                .next()
                .ok_or(StoreError::InvalidDirectorySequence)?
                .parse::<u64>()
                .map_err(|_| StoreError::InvalidDirectorySequence)?;
            if sequence == 0 || lines.next().is_some() || !text.ends_with('\n') {
                return Err(StoreError::InvalidDirectorySequence);
            }
            Ok(sequence)
        }

        /// Load the highest accepted lease sequence for the specified
        /// client public key. A key change requires an explicit re-provisioning
        /// procedure rather than silently resetting anti-replay state.
        pub fn load_lease_sequence(
            &self,
            expected_client_public_key: &str,
        ) -> Result<u64, StoreError> {
            let path = self.directory.join("client-lease-sequence.txt");
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(error) => return Err(StoreError::Io(error.to_string())),
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(StoreError::ReparsePoint);
            }
            let file = File::open(&path).map_err(|error| StoreError::Io(error.to_string()))?;
            let mut bounded = file.take(257);
            let mut bytes = Vec::new();
            bounded
                .read_to_end(&mut bytes)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            if bytes.len() > 256 {
                return Err(StoreError::InvalidLeaseSequence);
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::InvalidLeaseSequence)?;
            let mut lines = text.lines();
            if lines.next() != Some("FREEDOM-CLIENT-LEASE-SEQUENCE-V1") {
                return Err(StoreError::InvalidLeaseSequence);
            }
            let stored_key = lines.next().ok_or(StoreError::InvalidLeaseSequence)?;
            if stored_key != expected_client_public_key {
                return Err(StoreError::LeaseKeyMismatch);
            }
            let sequence = lines
                .next()
                .ok_or(StoreError::InvalidLeaseSequence)?
                .parse::<u64>()
                .map_err(|_| StoreError::InvalidLeaseSequence)?;
            if sequence == 0 || lines.next().is_some() || !text.ends_with('\n') {
                return Err(StoreError::InvalidLeaseSequence);
            }
            Ok(sequence)
        }

        /// Persist a lease sequence while binding it to the client public key.
        pub fn save_lease_sequence(
            &self,
            client_public_key: &str,
            sequence: u64,
        ) -> Result<(), StoreError> {
            if sequence == 0 || client_public_key.is_empty() || client_public_key.len() > 64 {
                return Err(StoreError::InvalidLeaseSequence);
            }
            let current = self.load_lease_sequence(client_public_key)?;
            if sequence < current {
                return Err(StoreError::LeaseSequenceRollback);
            }
            let path = self.directory.join("client-lease-sequence.txt");
            match fs::symlink_metadata(&path) {
                Ok(_) => reject_reparse_point(&path)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::Io(error.to_string())),
            }
            let contents =
                format!("FREEDOM-CLIENT-LEASE-SEQUENCE-V1\n{client_public_key}\n{sequence}\n");
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            file.write_all(contents.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| StoreError::Io(error.to_string()))?;
            Ok(())
        }

        /// Persist a new directory sequence without allowing rollback.
        /// A partial write causes subsequent loads to fail closed.
        pub fn save_directory_sequence(&self, sequence: u64) -> Result<(), StoreError> {
            if sequence == 0 {
                return Err(StoreError::InvalidDirectorySequence);
            }
            let current = self.load_directory_sequence()?;
            if sequence < current {
                return Err(StoreError::DirectorySequenceRollback);
            }

            let path = self.directory.join("directory-sequence.txt");
            match fs::symlink_metadata(&path) {
                Ok(_) => reject_reparse_point(&path)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::Io(error.to_string())),
            }
            let contents = format!("FREEDOM-DIRECTORY-SEQUENCE-V1\n{sequence}\n");
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .map_err(|error| StoreError::Io(error.to_string()))?;
            file.write_all(contents.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|error| StoreError::Io(error.to_string()))?;
            Ok(())
        }

        /// Remove the encrypted file after the tunnel service has stopped.
        pub fn remove_config(&self, tunnel_name: &str) -> Result<(), StoreError> {
            let path = self.config_path(tunnel_name)?;
            reject_reparse_point(&path)?;
            fs::remove_file(&path).map_err(map_not_found)
        }

        fn config_path(&self, tunnel_name: &str) -> Result<PathBuf, StoreError> {
            validate_tunnel_name(tunnel_name)?;
            Ok(self.directory.join(format!("{tunnel_name}.conf.dpapi")))
        }
    }

    fn ensure_directory(path: &Path) -> Result<(), StoreError> {
        match fs::create_dir(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StoreError::Io(error.to_string())),
        }
        reject_reparse_point(path)?;
        if !fs::metadata(path)
            .map_err(|error| StoreError::Io(error.to_string()))?
            .is_dir()
        {
            return Err(StoreError::InvalidProgramDataPath);
        }
        Ok(())
    }

    fn reject_reparse_point(path: &Path) -> Result<(), StoreError> {
        let metadata = fs::symlink_metadata(path).map_err(map_not_found)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(StoreError::ReparsePoint);
        }
        Ok(())
    }

    fn apply_restricted_acl(path: &Path) -> Result<(), StoreError> {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let icacls = system_root.join("System32").join("icacls.exe");
        let output = Command::new(icacls)
            .arg(path)
            .arg("/reset")
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(SYSTEM_SID)
            .arg(ADMINISTRATORS_SID)
            .arg("/setowner")
            .arg("*S-1-5-18")
            .output()
            .map_err(|error| StoreError::Io(error.to_string()))?;

        if !output.status.success() {
            return Err(StoreError::AclCommandFailed(output.status.code()));
        }
        Ok(())
    }

    fn map_not_found(error: std::io::Error) -> StoreError {
        if error.kind() == std::io::ErrorKind::NotFound {
            StoreError::ConfigMissing
        } else {
            StoreError::Io(error.to_string())
        }
    }
}

#[cfg(windows)]
pub use imp::ProtectedConfigStore;

#[cfg(not(windows))]
pub struct ProtectedConfigStore;

#[cfg(not(windows))]
impl ProtectedConfigStore {
    pub fn new() -> Result<Self, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn write_wireguard_config(
        &self,
        _tunnel_name: &str,
        _config: &WireGuardConfig,
    ) -> Result<PathBuf, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn read_wireguard_private_key(&self, _tunnel_name: &str) -> Result<PrivateKey, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn read_encrypted_config(&self, _tunnel_name: &str) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn write_bootstrap_config(&self, _contents: &str) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn load_bootstrap_config(&self) -> Result<String, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn remove_bootstrap_config(&self) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn save_registration_token(&self, _token: &str) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn load_registration_token(&self) -> Result<Zeroizing<String>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn save_client_private_key(&self, _private_key: &PrivateKey) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn load_client_private_key(&self) -> Result<PrivateKey, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn remove_registration_token(&self) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn write_firewall_script(&self, _script: &str) -> Result<PathBuf, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn firewall_state_path(&self) -> PathBuf {
        PathBuf::new()
    }
    pub fn load_directory_sequence(&self) -> Result<u64, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn save_directory_sequence(&self, _sequence: u64) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
    pub fn load_lease_sequence(
        &self,
        _expected_client_public_key: &str,
    ) -> Result<u64, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn save_lease_sequence(
        &self,
        _client_public_key: &str,
        _sequence: u64,
    ) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub fn remove_config(&self, _tunnel_name: &str) -> Result<(), StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
}

#[cfg(any(windows, test))]
fn extract_private_key(plaintext: &[u8]) -> Result<PrivateKey, StoreError> {
    let text =
        std::str::from_utf8(plaintext).map_err(|_| StoreError::InvalidWireGuardConfiguration)?;
    let mut in_interface = false;
    let mut interface_seen = false;
    let mut peer_seen = false;
    let mut encoded_key: Option<&str> = None;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            match line {
                "[Interface]" if !interface_seen && !peer_seen => {
                    interface_seen = true;
                    in_interface = true;
                }
                "[Peer]" if interface_seen && !peer_seen => {
                    in_interface = false;
                    peer_seen = true;
                }
                _ => return Err(StoreError::InvalidWireGuardConfiguration),
            }
            continue;
        }

        if let Some((name, value)) = line.split_once('=') {
            if name.trim() == "PrivateKey" {
                if !in_interface || encoded_key.is_some() {
                    return Err(StoreError::InvalidWireGuardConfiguration);
                }
                encoded_key = Some(value.trim());
            }
        }
    }

    if !interface_seen || !peer_seen {
        return Err(StoreError::InvalidWireGuardConfiguration);
    }
    let encoded_key = encoded_key.ok_or(StoreError::InvalidWireGuardConfiguration)?;
    PrivateKey::from_base64(encoded_key).map_err(StoreError::PrivateKey)
}

#[test]
fn extracts_private_key_from_interface_only() {
    let config = b"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n";
    let key = extract_private_key(config).unwrap();
    assert_eq!(format!("{key:?}"), "PrivateKey([REDACTED])");
}

#[test]
fn rejects_private_key_outside_interface_or_duplicate() {
    let outside = b"[Interface]\nAddress = 10.8.0.2/32\n[Peer]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n";
    assert!(matches!(
        extract_private_key(outside),
        Err(StoreError::InvalidWireGuardConfiguration)
    ));

    let duplicate = b"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n";
    assert!(matches!(
        extract_private_key(duplicate),
        Err(StoreError::InvalidWireGuardConfiguration)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_tokens_require_canonical_lowercase_hex() {
        assert!(valid_registration_token(&"a1".repeat(32)));
        assert!(!valid_registration_token(&"A1".repeat(32)));
        assert!(!valid_registration_token(&"a1".repeat(31)));
        assert!(!valid_registration_token(&"g1".repeat(32)));
    }

    #[test]
    fn tunnel_names_are_safe_file_name_components() {
        assert!(validate_tunnel_name("freedom-1").is_ok());
        assert_eq!(
            validate_tunnel_name("../freedom"),
            Err(StoreError::InvalidTunnelName)
        );
        assert_eq!(validate_tunnel_name(""), Err(StoreError::InvalidTunnelName));
    }

    #[cfg(not(windows))]
    #[test]
    fn protected_store_is_unavailable_off_windows() {
        assert!(matches!(
            ProtectedConfigStore::new(),
            Err(StoreError::UnsupportedPlatform)
        ));
    }
}
