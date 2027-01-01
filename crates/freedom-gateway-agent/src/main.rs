#![forbid(unsafe_code)]

//! Linux gateway agent. It polls the control plane over HTTPS, verifies
//! short-lived signed commands, applies only typed WireGuard peer operations,
//! and persists a monotonic command sequence for replay protection.

#[cfg(unix)]
mod agent {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use freedom_gateway_protocol::{
        PeerAction, VerifiedGatewayCommand, MAX_COMMAND_ENVELOPE_BYTES,
    };
    use ipnet::{Ipv4Net, Ipv6Net};
    use reqwest::{Client, StatusCode, Url};
    use serde::{Deserialize, Serialize};
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tokio::time::sleep;

    const CONFIG_SCHEMA_VERSION: u32 = 1;
    const MAX_CONFIG_BYTES: u64 = 64 * 1024;
    const MAX_TOKEN_BYTES: u64 = 4096;
    const MAX_BACKOFF_SECS: u64 = 60;
    const STATE_MAGIC: &str = "FREEDOM-GATEWAY-AGENT-STATE-V2";

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AgentConfig {
        schema_version: u32,
        gateway_id: String,
        control_plane_url: String,
        token_file: PathBuf,
        command_public_key: String,
        peerctl_path: PathBuf,
        peer_registry_path: PathBuf,
        wireguard_interface: String,
        client_ipv4_network: String,
        client_ipv6_prefix: String,
        server_ipv4_address: String,
        server_ipv6_address: String,
        state_file: PathBuf,
        poll_interval_secs: u64,
    }

    #[derive(Debug)]
    enum AgentError {
        InvalidConfiguration,
        InsecureFile,
        Io,
        Http,
        InvalidResponse,
        InvalidCommand,
        SequenceRollback,
        SequenceGap,
        PeerOperationFailed,
        StateCorrupt,
    }

    impl std::fmt::Display for AgentError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let message = match self {
                Self::InvalidConfiguration => "agent configuration is invalid",
                Self::InsecureFile => "agent file permissions or ownership are insecure",
                Self::Io => "gateway agent file operation failed",
                Self::Http => "control-plane request failed",
                Self::InvalidResponse => "control-plane response is invalid",
                Self::InvalidCommand => "signed gateway command was rejected",
                Self::SequenceRollback => "gateway command sequence rollback was rejected",
                Self::SequenceGap => "gateway command sequence has a gap",
                Self::PeerOperationFailed => "WireGuard peer operation failed",
                Self::StateCorrupt => "gateway agent state is corrupt",
            };
            formatter.write_str(message)
        }
    }

    impl std::error::Error for AgentError {}

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AgentState {
        sequence: u64,
        command_id: Option<String>,
        result: Option<String>,
    }

    impl Default for AgentState {
        fn default() -> Self {
            Self {
                sequence: 0,
                command_id: None,
                result: None,
            }
        }
    }

    #[derive(Serialize)]
    struct AckBody<'a> {
        sequence: u64,
        result: &'a str,
    }

    struct GatewayAgent {
        config: AgentConfig,
        token: String,
        command_key: [u8; 32],
        base_url: Url,
        client: Client,
    }

    fn read_root_only_file(path: &Path, maximum_bytes: u64) -> Result<String, AgentError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| AgentError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
            || metadata.len() > maximum_bytes
        {
            return Err(AgentError::InsecureFile);
        }
        fs::read_to_string(path).map_err(|_| AgentError::Io)
    }

    fn validate_identifier(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 48
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }

    fn validate_config(config: &AgentConfig) -> Result<(Url, [u8; 32]), AgentError> {
        if config.schema_version != CONFIG_SCHEMA_VERSION
            || !validate_identifier(&config.gateway_id)
            || !(2..=60).contains(&config.poll_interval_secs)
            || config.wireguard_interface.is_empty()
            || config.wireguard_interface.len() > 15
            || !config
                .wireguard_interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            || !config.peerctl_path.is_absolute()
            || !config.peer_registry_path.is_absolute()
            || !config.state_file.is_absolute()
            || !config.token_file.is_absolute()
        {
            return Err(AgentError::InvalidConfiguration);
        }

        let url =
            Url::parse(&config.control_plane_url).map_err(|_| AgentError::InvalidConfiguration)?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AgentError::InvalidConfiguration);
        }

        let command_key = STANDARD
            .decode(&config.command_public_key)
            .map_err(|_| AgentError::InvalidConfiguration)?;
        if command_key.len() != 32
            || command_key.iter().all(|byte| *byte == 0)
            || STANDARD.encode(&command_key) != config.command_public_key
        {
            return Err(AgentError::InvalidConfiguration);
        }
        let mut command_key_array = [0_u8; 32];
        command_key_array.copy_from_slice(&command_key);

        let ipv4_network: Ipv4Net = config
            .client_ipv4_network
            .parse()
            .map_err(|_| AgentError::InvalidConfiguration)?;
        let ipv6_network: Ipv6Net = config
            .client_ipv6_prefix
            .parse()
            .map_err(|_| AgentError::InvalidConfiguration)?;
        let server_ipv4: Ipv4Addr = config
            .server_ipv4_address
            .parse()
            .map_err(|_| AgentError::InvalidConfiguration)?;
        let server_ipv6: Ipv6Addr = config
            .server_ipv6_address
            .parse()
            .map_err(|_| AgentError::InvalidConfiguration)?;
        if ipv4_network.to_string() != config.client_ipv4_network
            || ipv6_network.to_string() != config.client_ipv6_prefix
            || !(16..=30).contains(&ipv4_network.prefix_len())
            || !(48..=120).contains(&ipv6_network.prefix_len())
            || server_ipv4.to_string() != config.server_ipv4_address
            || server_ipv6.to_string() != config.server_ipv6_address
            || !ipv4_network.contains(&server_ipv4)
            || server_ipv4 == ipv4_network.network()
            || server_ipv4 == ipv4_network.broadcast()
            || server_ipv4.is_unspecified()
            || server_ipv4.is_multicast()
            || server_ipv4.is_loopback()
            || !ipv6_network.contains(&server_ipv6)
            || server_ipv6 == ipv6_network.network()
            || server_ipv6.is_unspecified()
            || server_ipv6.is_multicast()
            || server_ipv6.is_loopback()
        {
            return Err(AgentError::InvalidConfiguration);
        }
        Ok((url, command_key_array))
    }

    impl GatewayAgent {
        fn load(config_path: &Path) -> Result<Self, AgentError> {
            verify_root_directory(
                config_path
                    .parent()
                    .ok_or(AgentError::InvalidConfiguration)?,
            )?;
            let config_text = read_root_only_file(config_path, MAX_CONFIG_BYTES)?;
            let config: AgentConfig =
                toml::from_str(&config_text).map_err(|_| AgentError::InvalidConfiguration)?;
            let (base_url, command_key) = validate_config(&config)?;
            verify_root_directory(
                config
                    .token_file
                    .parent()
                    .ok_or(AgentError::InvalidConfiguration)?,
            )?;
            let token = read_root_only_file(&config.token_file, MAX_TOKEN_BYTES)?;
            let token = token.trim().to_owned();
            if token.len() < 32
                || token.len() > 512
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(AgentError::InvalidConfiguration);
            }

            verify_root_directory(
                config
                    .peer_registry_path
                    .parent()
                    .ok_or(AgentError::InvalidConfiguration)?,
            )?;
            verify_root_directory(
                config
                    .state_file
                    .parent()
                    .ok_or(AgentError::InvalidConfiguration)?,
            )?;
            verify_root_directory_not_writable(
                config
                    .peerctl_path
                    .parent()
                    .ok_or(AgentError::InvalidConfiguration)?,
            )?;
            verify_root_executable(&config.peerctl_path)?;

            let client = Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .user_agent("FREEDOM-Gateway-Agent/0.1")
                .build()
                .map_err(|_| AgentError::Http)?;

            Ok(Self {
                config,
                token,
                command_key,
                base_url,
                client,
            })
        }

        fn endpoint(&self, suffix: &str) -> String {
            format!(
                "{}/v1/gateways/{}/{}",
                self.base_url.as_str().trim_end_matches('/'),
                self.config.gateway_id,
                suffix
            )
        }

        async fn poll(&self) -> Result<Option<String>, AgentError> {
            let response = self
                .client
                .get(self.endpoint("commands"))
                .bearer_auth(&self.token)
                .send()
                .await
                .map_err(|_| AgentError::Http)?;
            if response.status() == StatusCode::NO_CONTENT {
                return Ok(None);
            }
            if response.status() != StatusCode::OK {
                return Err(AgentError::Http);
            }
            if response
                .content_length()
                .is_some_and(|length| length > MAX_COMMAND_ENVELOPE_BYTES as u64)
            {
                return Err(AgentError::InvalidResponse);
            }
            let bytes = response.bytes().await.map_err(|_| AgentError::Http)?;
            if bytes.is_empty() || bytes.len() > MAX_COMMAND_ENVELOPE_BYTES {
                return Err(AgentError::InvalidResponse);
            }
            let envelope =
                String::from_utf8(bytes.to_vec()).map_err(|_| AgentError::InvalidResponse)?;
            Ok(Some(envelope))
        }

        async fn acknowledge(
            &self,
            command_id: &str,
            sequence: u64,
            result: &str,
        ) -> Result<(), AgentError> {
            let suffix = format!("commands/{command_id}/ack");
            let response = self
                .client
                .post(self.endpoint(&suffix))
                .bearer_auth(&self.token)
                .json(&AckBody { sequence, result })
                .send()
                .await
                .map_err(|_| AgentError::Http)?;
            if !response.status().is_success() {
                return Err(AgentError::Http);
            }
            Ok(())
        }

        async fn process(&self, envelope: &str) -> Result<(), AgentError> {
            let now = unix_time_now();
            let command = VerifiedGatewayCommand::verify(
                envelope,
                &self.command_key,
                now,
                1,
                &self.config.gateway_id,
            )
            .map_err(|_| AgentError::InvalidCommand)?;
            let state = load_state(&self.config.state_file)?;
            if command.sequence() == state.sequence {
                if state.command_id.as_deref() == Some(command.command_id()) {
                    let result = state.result.as_deref().ok_or(AgentError::StateCorrupt)?;
                    return self
                        .acknowledge(command.command_id(), command.sequence(), result)
                        .await;
                }
                return Err(AgentError::SequenceRollback);
            }
            if command.sequence() < state.sequence {
                return Err(AgentError::SequenceRollback);
            }
            if command.sequence() != state.sequence + 1 {
                return Err(AgentError::SequenceGap);
            }

            let action = command.action().clone();
            let config = self.config.clone_for_command();
            let result = tokio::task::spawn_blocking(move || apply_peer_action(&config, action))
                .await
                .map_err(|_| AgentError::PeerOperationFailed)?;
            if result.is_err() {
                // Mark the failed command as consumed so later command
                // sequences cannot be permanently blocked by a retry loop.
                save_state(
                    &self.config.state_file,
                    command.sequence(),
                    command.command_id(),
                    "failed",
                )?;
                let _ = self
                    .acknowledge(command.command_id(), command.sequence(), "failed")
                    .await;
                return Err(AgentError::PeerOperationFailed);
            }

            save_state(
                &self.config.state_file,
                command.sequence(),
                command.command_id(),
                "applied",
            )?;
            self.acknowledge(command.command_id(), command.sequence(), "applied")
                .await
        }

        async fn run(self) -> Result<(), AgentError> {
            let interval = Duration::from_secs(self.config.poll_interval_secs);
            let mut backoff = interval.as_secs();
            loop {
                match self.poll().await {
                    Ok(Some(envelope)) => match self.process(&envelope).await {
                        Ok(()) => backoff = interval.as_secs(),
                        Err(_) => backoff = (backoff.saturating_mul(2)).min(MAX_BACKOFF_SECS),
                    },
                    Ok(None) => backoff = interval.as_secs(),
                    Err(_) => backoff = (backoff.saturating_mul(2)).min(MAX_BACKOFF_SECS),
                }
                tokio::select! {
                    _ = sleep(Duration::from_secs(backoff.max(1))) => {}
                    signal = tokio::signal::ctrl_c() => {
                        if signal.is_ok() {
                            break;
                        }
                    }
                }
            }
            Ok(())
        }
    }

    impl AgentConfig {
        fn clone_for_command(&self) -> Self {
            Self {
                schema_version: self.schema_version,
                gateway_id: self.gateway_id.clone(),
                control_plane_url: self.control_plane_url.clone(),
                token_file: self.token_file.clone(),
                command_public_key: self.command_public_key.clone(),
                peerctl_path: self.peerctl_path.clone(),
                peer_registry_path: self.peer_registry_path.clone(),
                wireguard_interface: self.wireguard_interface.clone(),
                client_ipv4_network: self.client_ipv4_network.clone(),
                client_ipv6_prefix: self.client_ipv6_prefix.clone(),
                server_ipv4_address: self.server_ipv4_address.clone(),
                server_ipv6_address: self.server_ipv6_address.clone(),
                state_file: self.state_file.clone(),
                poll_interval_secs: self.poll_interval_secs,
            }
        }
    }

    fn verify_root_directory(path: &Path) -> Result<(), AgentError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| AgentError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
        {
            return Err(AgentError::InsecureFile);
        }
        Ok(())
    }

    fn verify_root_directory_not_writable(path: &Path) -> Result<(), AgentError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| AgentError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(AgentError::InsecureFile);
        }
        Ok(())
    }

    fn verify_root_executable(path: &Path) -> Result<(), AgentError> {
        let metadata = fs::symlink_metadata(path).map_err(|_| AgentError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(AgentError::InsecureFile);
        }
        Ok(())
    }

    fn load_state(path: &Path) -> Result<AgentState, AgentError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AgentState::default())
            }
            Err(_) => return Err(AgentError::Io),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 256
        {
            return Err(AgentError::InsecureFile);
        }
        let content = fs::read_to_string(path).map_err(|_| AgentError::Io)?;
        let lines = content.lines().collect::<Vec<_>>();
        if lines.len() != 4 || lines[0] != STATE_MAGIC {
            return Err(AgentError::StateCorrupt);
        }
        let sequence = lines[1]
            .parse::<u64>()
            .map_err(|_| AgentError::StateCorrupt)?;
        let command_id = if lines[2] == "-" {
            None
        } else if valid_command_id(lines[2]) {
            Some(lines[2].to_owned())
        } else {
            return Err(AgentError::StateCorrupt);
        };
        let result = match lines[3] {
            "applied" | "failed" if sequence > 0 => Some(lines[3].to_owned()),
            "-" if sequence == 0 => None,
            _ => return Err(AgentError::StateCorrupt),
        };
        if (sequence == 0) != command_id.is_none() || !content.ends_with('\n') {
            return Err(AgentError::StateCorrupt);
        }
        Ok(AgentState {
            sequence,
            command_id,
            result,
        })
    }

    fn valid_command_id(value: &str) -> bool {
        value.len() == 32
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn save_state(
        path: &Path,
        sequence: u64,
        command_id: &str,
        result: &str,
    ) -> Result<(), AgentError> {
        if sequence == 0 || !valid_command_id(command_id) || !matches!(result, "applied" | "failed")
        {
            return Err(AgentError::StateCorrupt);
        }
        let parent = path.parent().ok_or(AgentError::InvalidConfiguration)?;
        verify_root_directory(parent)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(AgentError::InsecureFile)
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(AgentError::Io),
        }

        let temporary = parent.join(format!(".agent-state-{command_id}.tmp"));
        match fs::symlink_metadata(&temporary) {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o077 != 0 =>
            {
                return Err(AgentError::InsecureFile)
            }
            Ok(_) => fs::remove_file(&temporary).map_err(|_| AgentError::Io)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(AgentError::Io),
        }

        let content = format!("{STATE_MAGIC}\n{sequence}\n{command_id}\n{result}\n");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| AgentError::Io)?;
        file.write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| AgentError::Io)?;
        fs::rename(&temporary, path).map_err(|_| AgentError::Io)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| AgentError::Io)?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| AgentError::Io)?;
        Ok(())
    }

    fn apply_peer_action(config: &AgentConfig, action: PeerAction) -> Result<(), AgentError> {
        let mut command = Command::new(&config.peerctl_path);
        command
            .arg("--registry")
            .arg(&config.peer_registry_path)
            .arg("--interface")
            .arg(&config.wireguard_interface)
            .arg("--ipv4-network")
            .arg(&config.client_ipv4_network)
            .arg("--ipv6-network")
            .arg(&config.client_ipv6_prefix)
            .arg("--server-ipv4")
            .arg(&config.server_ipv4_address)
            .arg("--server-ipv6")
            .arg(&config.server_ipv6_address);

        match action {
            PeerAction::AddPeer {
                public_key,
                ipv4_address,
                ipv6_address,
            } => {
                let ipv4 = ipv4_address
                    .strip_suffix("/32")
                    .ok_or(AgentError::InvalidCommand)?;
                let ipv6 = ipv6_address
                    .strip_suffix("/128")
                    .ok_or(AgentError::InvalidCommand)?;
                command
                    .arg("add")
                    .arg("--public-key")
                    .arg(public_key)
                    .arg("--ipv4")
                    .arg(ipv4)
                    .arg("--ipv6")
                    .arg(ipv6);
            }
            PeerAction::RemovePeer { public_key } => {
                command.arg("remove").arg("--public-key").arg(public_key);
            }
        }

        let status = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| AgentError::PeerOperationFailed)?;
        if !status.success() {
            return Err(AgentError::PeerOperationFailed);
        }
        Ok(())
    }

    fn unix_time_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    pub async fn run(config_path: &Path) -> Result<(), AgentError> {
        let agent = GatewayAgent::load(config_path)?;
        agent.run().await
    }
}

#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
#[tokio::main]
async fn main() {
    let config_path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/freedom-gateway/agent.toml"));
    if agent::run(&config_path).await.is_err() {
        eprintln!("freedom-gateway-agent: startup or runtime failure; check service configuration and permissions");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("freedom-gateway-agent is supported only on Unix gateway hosts.");
}
