#![forbid(unsafe_code)]

//! Self-hosted control plane. It serves a verified signed gateway directory,
//! uses proof-of-work for anonymous registration, queues signed peer commands,
//! and issues key-bound client leases only after gateway acknowledgement.

#[cfg(unix)]
mod server {
    use axum::body::Body;
    use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
    use axum::http::{header, HeaderMap, Response, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use freedom_directory::VerifiedDirectory;
    use freedom_gateway_protocol::{sign_command, GatewayCommandPayload, PeerAction};
    use freedom_provisioning::{sign_lease, ClientLeasePayload};
    use ipnet::{Ipv4Net, Ipv6Net};
    use nix::unistd::Uid;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use zeroize::{Zeroize, Zeroizing};

    const CONFIG_SCHEMA_VERSION: u32 = 1;
    const MAX_CONFIG_BYTES: u64 = 64 * 1024;
    const MAX_DIRECTORY_BYTES: u64 = 256 * 1024;
    const MAX_KEY_FILE_BYTES: u64 = 4096;
    const MAX_CHALLENGES: usize = 10_000;
    const MAX_CHALLENGE_SOLUTION_BYTES: usize = 128;
    const MAX_ALLOC_CANDIDATES: u128 = 65_536;
    const LEASE_RENEW_BEFORE_SECS: u64 = 6 * 60 * 60;
    const LEASE_LIFETIME_SECS: u64 = 24 * 60 * 60;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ControlPlaneConfig {
        schema_version: u32,
        listen_address: String,
        database_path: PathBuf,
        directory_envelope_path: PathBuf,
        directory_root_public_key: String,
        lease_signing_key_path: PathBuf,
        command_signing_key_path: PathBuf,
        gateway_tokens_path: PathBuf,
        pow_difficulty_bits: u8,
        challenge_ttl_secs: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GatewayTokenFile {
        gateway_tokens: HashMap<String, String>,
    }

    #[derive(Clone)]
    struct AppState {
        database: Arc<Mutex<Connection>>,
        directory: Arc<VerifiedDirectory>,
        directory_envelope: Arc<String>,
        lease_signing_key: Arc<SigningKey>,
        command_signing_key: Arc<SigningKey>,
        gateway_token_hashes: Arc<HashMap<String, String>>,
        challenges: Arc<Mutex<HashMap<String, Challenge>>>,
        pow_difficulty_bits: u8,
        challenge_ttl_secs: u64,
    }

    #[derive(Clone)]
    struct Challenge {
        nonce: [u8; 32],
        expires_at: u64,
    }

    #[derive(Serialize)]
    struct ChallengeResponse {
        challenge_id: String,
        nonce: String,
        difficulty_bits: u8,
        expires_at: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RegistrationRequest {
        challenge_id: String,
        solution: String,
        gateway_id: String,
        client_public_key: String,
    }

    #[derive(Serialize)]
    struct RegistrationResponse {
        status: &'static str,
        gateway_id: String,
        client_public_key: String,
        client_ipv4_address: String,
        client_ipv6_address: String,
        registration_token: String,
        poll_after_secs: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AckRequest {
        sequence: u64,
        result: String,
    }

    #[derive(Serialize)]
    struct LeaseResponse {
        envelope: String,
    }

    #[derive(Serialize)]
    struct PendingResponse {
        status: &'static str,
        retry_after_secs: u32,
    }

    #[derive(Serialize)]
    struct ErrorResponse {
        error: &'static str,
    }

    #[derive(Debug)]
    enum ControlPlaneError {
        Invalid,
        Duplicate,
        NoAddresses,
        NotFound,
        Conflict,
        Database,
        Signing,
    }

    #[derive(Debug)]
    enum LeaseResult {
        Pending,
        Ready(String),
        Revoked,
    }

    type ApiResult<T> = Result<T, ApiError>;

    struct ApiError {
        status: StatusCode,
        code: &'static str,
    }

    impl IntoResponse for ApiError {
        fn into_response(self) -> Response<Body> {
            (self.status, Json(ErrorResponse { error: self.code })).into_response()
        }
    }

    impl ApiError {
        fn bad_request() -> Self {
            Self {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_request",
            }
        }

        fn unauthorized() -> Self {
            Self {
                status: StatusCode::UNAUTHORIZED,
                code: "unauthorized",
            }
        }

        fn forbidden() -> Self {
            Self {
                status: StatusCode::FORBIDDEN,
                code: "not_authorized",
            }
        }

        fn conflict() -> Self {
            Self {
                status: StatusCode::CONFLICT,
                code: "conflict",
            }
        }

        fn unavailable() -> Self {
            Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "temporarily_unavailable",
            }
        }

        fn internal() -> Self {
            Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal_error",
            }
        }
    }

    fn unix_time_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    fn read_owner_only_file(path: &Path, maximum_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "file unavailable")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != Uid::current().as_raw()
            || metadata.mode() & 0o077 != 0
            || metadata.len() > maximum_bytes
        {
            return Err("file permissions invalid");
        }
        let bytes = fs::read(path).map_err(|_| "file unavailable")?;
        Ok(Zeroizing::new(bytes))
    }

    fn verify_private_directory(path: &Path) -> Result<(), String> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "directory unavailable")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != Uid::current().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err("directory permissions invalid");
        }
        Ok(())
    }

    fn decode_key(value: &str) -> Result<[u8; 32], String> {
        let decoded = STANDARD.decode(value).map_err(|_| "invalid key encoding")?;
        if decoded.len() != 32
            || decoded.iter().all(|byte| *byte == 0)
            || STANDARD.encode(&decoded) != value
        {
            return Err("invalid key length or encoding");
        }
        let mut key = [0_u8; 32];
        key.copy_from_slice(&decoded);
        Ok(key)
    }

    fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
        let bytes = read_owner_only_file(path, MAX_KEY_FILE_BYTES)?;
        let encoded = std::str::from_utf8(&bytes)
            .map_err(|_| "invalid key file")?
            .trim();
        let mut seed = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| "invalid key file")?);
        if seed.len() != 32
            || seed.iter().all(|byte| *byte == 0)
            || STANDARD.encode(&*seed) != encoded
        {
            return Err("invalid signing key");
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        raw.copy_from_slice(&seed);
        seed.zeroize();
        let signing_key = SigningKey::from_bytes(&raw);
        raw.zeroize();
        Ok(signing_key)
    }

    fn validate_public_key(value: &str) -> bool {
        let Ok(decoded) = STANDARD.decode(value) else {
            return false;
        };
        decoded.len() == 32
            && decoded.iter().any(|byte| *byte != 0)
            && STANDARD.encode(&decoded) == value
    }

    fn hash_token(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    fn valid_hash(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn constant_time_equal(left: &str, right: &str) -> bool {
        if left.len() != right.len() {
            return false;
        }
        left.bytes()
            .zip(right.bytes())
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
    }

    fn initialize_database(path: &Path) -> Result<Connection, String> {
        verify_private_directory(path.parent().ok_or("invalid database path")?)?;
        if let Ok(metadata) = fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.uid() != Uid::current().as_raw()
                || metadata.mode() & 0o077 != 0
            {
                return Err("database permissions invalid");
            }
        }

        let connection = Connection::open(path).map_err(|_| "database open failed")?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA secure_delete=ON;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS metadata (
                 key TEXT PRIMARY KEY,
                 value INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS peers (
                 public_key TEXT PRIMARY KEY,
                 gateway_id TEXT NOT NULL,
                 ipv4_address TEXT NOT NULL UNIQUE,
                 ipv6_address TEXT NOT NULL UNIQUE,
                 registration_token_hash TEXT NOT NULL UNIQUE,
                 status TEXT NOT NULL,
                 lease_sequence INTEGER NOT NULL DEFAULT 0,
                 lease_expires_at INTEGER NOT NULL DEFAULT 0,
                 lease_envelope TEXT
             );
             CREATE TABLE IF NOT EXISTS gateway_sequences (
                 gateway_id TEXT PRIMARY KEY,
                 sequence INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS gateway_commands (
                 command_id TEXT PRIMARY KEY,
                 gateway_id TEXT NOT NULL,
                 sequence INTEGER NOT NULL,
                 client_public_key TEXT NOT NULL,
                 action TEXT NOT NULL,
                 envelope TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 status TEXT NOT NULL,
                 UNIQUE(gateway_id, sequence)
             );
             CREATE INDEX IF NOT EXISTS gateway_commands_pending
                 ON gateway_commands(gateway_id, status, sequence);
             CREATE TABLE IF NOT EXISTS gateway_command_receipts (
                 gateway_id TEXT NOT NULL,
                 command_id TEXT NOT NULL,
                 sequence INTEGER NOT NULL,
                 result TEXT NOT NULL,
                 acknowledged_at INTEGER NOT NULL,
                 PRIMARY KEY(gateway_id, command_id)
             );",
            )
            .map_err(|_| "database schema initialization failed")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|_| "database permissions could not be set")?;
        Ok(connection)
    }

    fn load_state(config_path: &Path) -> Result<AppState, String> {
        verify_private_directory(config_path.parent().ok_or("invalid config path")?)?;
        let config_bytes = read_owner_only_file(config_path, MAX_CONFIG_BYTES)?;
        let config_text =
            std::str::from_utf8(&config_bytes).map_err(|_| "invalid config encoding")?;
        let config: ControlPlaneConfig =
            toml::from_str(config_text).map_err(|_| "invalid control-plane config")?;
        if config.schema_version != CONFIG_SCHEMA_VERSION
            || !(12..=24).contains(&config.pow_difficulty_bits)
            || !(60..=600).contains(&config.challenge_ttl_secs)
            || !config.database_path.is_absolute()
            || !config.directory_envelope_path.is_absolute()
            || !config.lease_signing_key_path.is_absolute()
            || !config.command_signing_key_path.is_absolute()
            || !config.gateway_tokens_path.is_absolute()
        {
            return Err("control-plane config validation failed");
        }
        let listen_address: SocketAddr = config
            .listen_address
            .parse()
            .map_err(|_| "invalid listen address")?;
        if !listen_address.ip().is_loopback() {
            return Err("control plane must bind to loopback behind a TLS reverse proxy");
        }

        let database = Arc::new(Mutex::new(initialize_database(&config.database_path)?));
        let minimum_directory_sequence = {
            let connection = database.lock().map_err(|_| "database lock failed")?;
            let stored: Option<i64> = connection
                .query_row(
                    "SELECT value FROM metadata WHERE key = 'directory_sequence'",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| "directory sequence state is invalid")?;
            match stored {
                Some(value) => {
                    u64::try_from(value).map_err(|_| "directory sequence state is invalid")?
                }
                None => 1,
            }
        };

        let directory_bytes =
            read_owner_only_file(&config.directory_envelope_path, MAX_DIRECTORY_BYTES)?;
        let directory_envelope = String::from_utf8(directory_bytes.to_vec())
            .map_err(|_| "invalid directory envelope")?;
        let directory_root = decode_key(&config.directory_root_public_key)?;
        let directory = VerifiedDirectory::verify(
            &directory_envelope,
            &directory_root,
            unix_time_now(),
            minimum_directory_sequence,
        )
        .map_err(|_| "signed gateway directory verification failed")?;
        {
            let sequence = i64::try_from(directory.sequence())
                .map_err(|_| "directory sequence exceeds supported storage range")?;
            let connection = database.lock().map_err(|_| "database lock failed")?;
            connection
                .execute(
                    "INSERT INTO metadata(key, value) VALUES ('directory_sequence', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    [sequence],
                )
                .map_err(|_| "directory sequence state could not be persisted")?;
        }

        let lease_signing_key = load_signing_key(&config.lease_signing_key_path)?;
        let command_signing_key = load_signing_key(&config.command_signing_key_path)?;

        let token_bytes = read_owner_only_file(&config.gateway_tokens_path, MAX_CONFIG_BYTES)?;
        let token_text =
            std::str::from_utf8(&token_bytes).map_err(|_| "invalid gateway token file")?;
        let token_file: GatewayTokenFile =
            toml::from_str(token_text).map_err(|_| "invalid gateway token file")?;
        for (gateway_id, token_hash) in &token_file.gateway_tokens {
            if directory.gateway(gateway_id).is_none() || !valid_hash(token_hash) {
                return Err("gateway token configuration is invalid");
            }
        }

        Ok(AppState {
            database,
            directory: Arc::new(directory),
            directory_envelope: Arc::new(directory_envelope),
            lease_signing_key: Arc::new(lease_signing_key),
            command_signing_key: Arc::new(command_signing_key),
            gateway_token_hashes: Arc::new(token_file.gateway_tokens),
            challenges: Arc::new(Mutex::new(HashMap::new())),
            pow_difficulty_bits: config.pow_difficulty_bits,
            challenge_ttl_secs: config.challenge_ttl_secs,
        })
    }

    fn random_hex<const N: usize>() -> String {
        let mut bytes = [0_u8; N];
        OsRng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    fn has_leading_zero_bits(hash: &[u8], difficulty_bits: u8) -> bool {
        let full_bytes = usize::from(difficulty_bits / 8);
        let remaining_bits = difficulty_bits % 8;
        if hash.iter().take(full_bytes).any(|byte| *byte != 0) {
            return false;
        }
        remaining_bits == 0
            || hash
                .get(full_bytes)
                .is_some_and(|byte| byte >> (8 - remaining_bits) == 0)
    }

    fn verify_proof_of_work(nonce: &[u8; 32], solution: &str, difficulty_bits: u8) -> bool {
        if solution.is_empty()
            || solution.len() > MAX_CHALLENGE_SOLUTION_BYTES
            || !solution.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(solution.as_bytes());
        has_leading_zero_bits(&hasher.finalize(), difficulty_bits)
    }

    async fn issue_challenge(State(state): State<AppState>) -> ApiResult<Json<ChallengeResponse>> {
        let now = unix_time_now();
        let mut challenges = state.challenges.lock().map_err(|_| ApiError::internal())?;
        challenges.retain(|_, challenge| challenge.expires_at > now);
        if challenges.len() >= MAX_CHALLENGES {
            return Err(ApiError::unavailable());
        }
        let challenge_id = random_hex::<16>();
        let mut nonce = [0_u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let expires_at = now.saturating_add(state.challenge_ttl_secs);
        challenges.insert(challenge_id.clone(), Challenge { nonce, expires_at });
        Ok(Json(ChallengeResponse {
            challenge_id,
            nonce: hex::encode(nonce),
            difficulty_bits: state.pow_difficulty_bits,
            expires_at,
        }))
    }

    async fn register_client(
        State(state): State<AppState>,
        Json(request): Json<RegistrationRequest>,
    ) -> ApiResult<Json<RegistrationResponse>> {
        if request.challenge_id.len() != 32
            || request.solution.is_empty()
            || request.solution.len() > MAX_CHALLENGE_SOLUTION_BYTES
            || !validate_public_key(&request.client_public_key)
        {
            return Err(ApiError::bad_request());
        }
        let challenge = state
            .challenges
            .lock()
            .map_err(|_| ApiError::internal())?
            .remove(&request.challenge_id)
            .ok_or_else(ApiError::bad_request)?;
        if challenge.expires_at <= unix_time_now()
            || !verify_proof_of_work(
                &challenge.nonce,
                &request.solution,
                state.pow_difficulty_bits,
            )
        {
            return Err(ApiError::bad_request());
        }
        let gateway = state
            .directory
            .gateway(&request.gateway_id)
            .cloned()
            .ok_or_else(ApiError::bad_request)?;
        if !state.gateway_token_hashes.contains_key(&request.gateway_id) {
            return Err(ApiError::unavailable());
        }

        let database = state.database.clone();
        let command_key = state.command_signing_key.clone();
        let result = tokio::task::spawn_blocking(move || {
            register_in_database(database, gateway, request.client_public_key, command_key)
        })
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(map_control_plane_error)?;

        Ok(Json(result))
    }

    fn register_in_database(
        database: Arc<Mutex<Connection>>,
        gateway: freedom_config::Gateway,
        client_public_key: String,
        command_signing_key: Arc<SigningKey>,
    ) -> Result<RegistrationResponse, ControlPlaneError> {
        let mut connection = database.lock().map_err(|_| ControlPlaneError::Database)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ControlPlaneError::Database)?;
        let (ipv4_address, ipv6_address) = allocate_addresses(&transaction, &gateway)?;
        let registration_token = random_hex::<32>();
        let token_hash = hash_token(&registration_token);
        let sequence = next_gateway_sequence(&transaction, &gateway.id)?;
        let command_id = random_hex::<16>();
        let now = unix_time_now();
        let expires_at = now.saturating_add(600);
        let payload = GatewayCommandPayload {
            schema_version: freedom_gateway_protocol::GATEWAY_COMMAND_SCHEMA_VERSION,
            command_id: command_id.clone(),
            sequence,
            gateway_id: gateway.id.clone(),
            issued_at: now,
            expires_at,
            action: PeerAction::AddPeer {
                public_key: client_public_key.clone(),
                ipv4_address: format!("{ipv4_address}/32"),
                ipv6_address: format!("{ipv6_address}/128"),
            },
        };
        let envelope = sign_command(&payload, &command_signing_key, now)
            .map_err(|_| ControlPlaneError::Signing)?;

        transaction
            .execute(
                "INSERT INTO peers (
                public_key, gateway_id, ipv4_address, ipv6_address,
                registration_token_hash, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')",
                params![
                    client_public_key,
                    gateway.id,
                    ipv4_address,
                    ipv6_address,
                    token_hash
                ],
            )
            .map_err(|error| {
                if matches!(error, rusqlite::Error::SqliteFailure(_, _)) {
                    ControlPlaneError::Duplicate
                } else {
                    ControlPlaneError::Database
                }
            })?;
        transaction
            .execute(
                "INSERT INTO gateway_commands (
                command_id, gateway_id, sequence, client_public_key,
                action, envelope, issued_at, expires_at, status
             ) VALUES (?1, ?2, ?3, ?4, 'add', ?5, ?6, ?7, 'pending')",
                params![
                    command_id,
                    gateway.id,
                    sequence as i64,
                    client_public_key,
                    envelope,
                    now as i64,
                    expires_at as i64
                ],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .commit()
            .map_err(|_| ControlPlaneError::Database)?;

        Ok(RegistrationResponse {
            status: "pending",
            gateway_id: gateway.id,
            client_public_key,
            client_ipv4_address: ipv4_address,
            client_ipv6_address: ipv6_address,
            registration_token,
            poll_after_secs: 2,
        })
    }

    fn next_gateway_sequence(
        transaction: &Transaction<'_>,
        gateway_id: &str,
    ) -> Result<u64, ControlPlaneError> {
        transaction
            .execute(
                "INSERT OR IGNORE INTO gateway_sequences(gateway_id, sequence) VALUES (?1, 0)",
                [gateway_id],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .execute(
                "UPDATE gateway_sequences SET sequence = sequence + 1 WHERE gateway_id = ?1",
                [gateway_id],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        let sequence: i64 = transaction
            .query_row(
                "SELECT sequence FROM gateway_sequences WHERE gateway_id = ?1",
                [gateway_id],
                |row| row.get(0),
            )
            .map_err(|_| ControlPlaneError::Database)?;
        u64::try_from(sequence).map_err(|_| ControlPlaneError::Database)
    }

    fn map_control_plane_error(error: ControlPlaneError) -> ApiError {
        match error {
            ControlPlaneError::Invalid => ApiError::bad_request(),
            ControlPlaneError::Duplicate | ControlPlaneError::Conflict => ApiError::conflict(),
            ControlPlaneError::NoAddresses => ApiError::unavailable(),
            ControlPlaneError::NotFound => ApiError::unauthorized(),
            ControlPlaneError::Database | ControlPlaneError::Signing => ApiError::internal(),
        }
    }

    fn bearer_token(headers: &HeaderMap) -> Result<String, ApiError> {
        let value = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(ApiError::unauthorized)?;
        let token = value
            .strip_prefix("Bearer ")
            .ok_or_else(ApiError::unauthorized)?;
        if token.len() < 32
            || token.len() > 512
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(ApiError::unauthorized());
        }
        Ok(token.to_owned())
    }

    fn authenticate_gateway(
        state: &AppState,
        gateway_id: &str,
        headers: &HeaderMap,
    ) -> ApiResult<()> {
        let token = bearer_token(headers)?;
        let actual_hash = hash_token(&token);
        let expected_hash = state
            .gateway_token_hashes
            .get(gateway_id)
            .ok_or_else(ApiError::unauthorized)?;
        if !constant_time_equal(&actual_hash, expected_hash) {
            return Err(ApiError::unauthorized());
        }
        Ok(())
    }

    async fn poll_gateway_command(
        State(state): State<AppState>,
        AxumPath(gateway_id): AxumPath<String>,
        headers: HeaderMap,
    ) -> ApiResult<Response<Body>> {
        authenticate_gateway(&state, &gateway_id, &headers)?;
        let database = state.database.clone();
        let command_key = state.command_signing_key.clone();
        let envelope = tokio::task::spawn_blocking(move || {
            pending_gateway_command(database, &gateway_id, command_key)
        })
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(map_control_plane_error)?;

        match envelope {
            Some(envelope) => Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(envelope))
                .map_err(|_| ApiError::internal()),
            None => Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Body::empty())
                .map_err(|_| ApiError::internal()),
        }
    }

    fn pending_gateway_command(
        database: Arc<Mutex<Connection>>,
        gateway_id: &str,
        signing_key: Arc<SigningKey>,
    ) -> Result<Option<String>, ControlPlaneError> {
        let mut connection = database.lock().map_err(|_| ControlPlaneError::Database)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ControlPlaneError::Database)?;
        let row: Option<(String, i64, String, String, String, i64)> = transaction
            .query_row(
                "SELECT command_id, sequence, client_public_key, action, envelope, expires_at
             FROM gateway_commands
             WHERE gateway_id = ?1 AND status = 'pending'
             ORDER BY sequence LIMIT 1",
                [gateway_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ControlPlaneError::Database)?;

        let Some((command_id, sequence, client_public_key, action, current_envelope, expires_at)) =
            row
        else {
            transaction
                .commit()
                .map_err(|_| ControlPlaneError::Database)?;
            return Ok(None);
        };
        let now = unix_time_now();
        if expires_at as u64 > now {
            transaction
                .commit()
                .map_err(|_| ControlPlaneError::Database)?;
            return Ok(Some(current_envelope));
        }

        let peer_action = match action.as_str() {
            "add" => {
                let (ipv4, ipv6): (String, String) = transaction
                    .query_row(
                        "SELECT ipv4_address, ipv6_address FROM peers WHERE public_key = ?1",
                        [&client_public_key],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(|_| ControlPlaneError::NotFound)?;
                PeerAction::AddPeer {
                    public_key: client_public_key.clone(),
                    ipv4_address: format!("{ipv4}/32"),
                    ipv6_address: format!("{ipv6}/128"),
                }
            }
            "remove" => PeerAction::RemovePeer {
                public_key: client_public_key.clone(),
            },
            _ => return Err(ControlPlaneError::Invalid),
        };
        let expires = now.saturating_add(600);
        let payload = GatewayCommandPayload {
            schema_version: freedom_gateway_protocol::GATEWAY_COMMAND_SCHEMA_VERSION,
            command_id: command_id.clone(),
            sequence: sequence as u64,
            gateway_id: gateway_id.to_owned(),
            issued_at: now,
            expires_at: expires,
            action: peer_action,
        };
        let envelope =
            sign_command(&payload, &signing_key, now).map_err(|_| ControlPlaneError::Signing)?;
        transaction
            .execute(
                "UPDATE gateway_commands SET envelope = ?1, issued_at = ?2, expires_at = ?3
             WHERE command_id = ?4",
                params![envelope, now as i64, expires as i64, command_id],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .commit()
            .map_err(|_| ControlPlaneError::Database)?;
        Ok(Some(envelope))
    }

    async fn acknowledge_gateway_command(
        State(state): State<AppState>,
        AxumPath((gateway_id, command_id)): AxumPath<(String, String)>,
        headers: HeaderMap,
        Json(request): Json<AckRequest>,
    ) -> ApiResult<StatusCode> {
        authenticate_gateway(&state, &gateway_id, &headers)?;
        if !matches!(request.result.as_str(), "applied" | "failed") {
            return Err(ApiError::bad_request());
        }
        let database = state.database.clone();
        let command_signing_key = state.command_signing_key.clone();
        tokio::task::spawn_blocking(move || {
            acknowledge_in_database(
                database,
                &gateway_id,
                &command_id,
                request.sequence,
                &request.result,
                command_signing_key,
            )
        })
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(map_control_plane_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    fn acknowledge_in_database(
        database: Arc<Mutex<Connection>>,
        gateway_id: &str,
        command_id: &str,
        sequence: u64,
        result: &str,
        command_signing_key: Arc<SigningKey>,
    ) -> Result<(), ControlPlaneError> {
        let mut connection = database.lock().map_err(|_| ControlPlaneError::Database)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ControlPlaneError::Database)?;
        let row: Option<(i64, String, String)> = transaction
            .query_row(
                "SELECT sequence, client_public_key, action
             FROM gateway_commands WHERE command_id = ?1 AND gateway_id = ?2",
                params![command_id, gateway_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| ControlPlaneError::Database)?;

        let Some((stored_sequence, client_public_key, action)) = row else {
            let receipt: Option<(i64, String)> = transaction
                .query_row(
                    "SELECT sequence, result FROM gateway_command_receipts
                 WHERE gateway_id = ?1 AND command_id = ?2",
                    params![gateway_id, command_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|_| ControlPlaneError::Database)?;
            return match receipt {
                Some((stored, stored_result))
                    if stored as u64 == sequence && stored_result == result =>
                {
                    transaction
                        .commit()
                        .map_err(|_| ControlPlaneError::Database)?;
                    Ok(())
                }
                Some(_) => Err(ControlPlaneError::Conflict),
                None => Err(ControlPlaneError::NotFound),
            };
        };

        if stored_sequence as u64 != sequence {
            return Err(ControlPlaneError::Conflict);
        }

        match (action.as_str(), result) {
            ("add", "applied") => {
                transaction
                    .execute(
                        "UPDATE peers SET status = 'active'
                     WHERE public_key = ?1 AND status = 'pending'",
                        [&client_public_key],
                    )
                    .map_err(|_| ControlPlaneError::Database)?;
            }
            ("add", "failed") => {
                let peer_status: Option<String> = transaction
                    .query_row(
                        "SELECT status FROM peers WHERE public_key = ?1",
                        [&client_public_key],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|_| ControlPlaneError::Database)?;
                if let Some(status) = peer_status {
                    if status == "pending" {
                        transaction
                            .execute(
                                "UPDATE peers SET status = 'cleanup_pending'
                             WHERE public_key = ?1",
                                [&client_public_key],
                            )
                            .map_err(|_| ControlPlaneError::Database)?;
                    }
                    let has_remove: bool = transaction
                        .query_row(
                            "SELECT EXISTS(
                            SELECT 1 FROM gateway_commands
                            WHERE gateway_id = ?1 AND client_public_key = ?2
                              AND action = 'remove' AND status = 'pending'
                         )",
                            params![gateway_id, client_public_key],
                            |row| row.get(0),
                        )
                        .map_err(|_| ControlPlaneError::Database)?;
                    if !has_remove {
                        queue_remove_command(
                            &transaction,
                            gateway_id,
                            &client_public_key,
                            &command_signing_key,
                        )?;
                    }
                }
            }
            ("remove", "applied") => {
                transaction
                    .execute(
                        "DELETE FROM peers WHERE public_key = ?1",
                        [&client_public_key],
                    )
                    .map_err(|_| ControlPlaneError::Database)?;
            }
            ("remove", "failed") => {
                transaction
                    .execute(
                        "UPDATE peers
                     SET status = CASE
                         WHEN status = 'cleanup_pending' THEN 'cleanup_failed'
                         ELSE 'revocation_failed'
                     END
                     WHERE public_key = ?1
                       AND status IN ('cleanup_pending','revocation_pending')",
                        [&client_public_key],
                    )
                    .map_err(|_| ControlPlaneError::Database)?;
            }
            _ => return Err(ControlPlaneError::Invalid),
        }

        let now = unix_time_now();
        transaction
            .execute(
                "INSERT INTO gateway_command_receipts
             (gateway_id, command_id, sequence, result, acknowledged_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
                params![gateway_id, command_id, sequence as i64, result, now as i64],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .execute(
                "DELETE FROM gateway_commands WHERE command_id = ?1",
                [command_id],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .execute(
                "DELETE FROM gateway_command_receipts WHERE acknowledged_at < ?1",
                [now.saturating_sub(7 * 24 * 60 * 60) as i64],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .commit()
            .map_err(|_| ControlPlaneError::Database)?;
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|_| ControlPlaneError::Database)?;
        Ok(())
    }

    fn queue_remove_command(
        transaction: &Transaction<'_>,
        gateway_id: &str,
        client_public_key: &str,
        signing_key: &SigningKey,
    ) -> Result<(), ControlPlaneError> {
        let sequence = next_gateway_sequence(transaction, gateway_id)?;
        let command_id = random_hex::<16>();
        let now = unix_time_now();
        let expires_at = now.saturating_add(600);
        let payload = GatewayCommandPayload {
            schema_version: freedom_gateway_protocol::GATEWAY_COMMAND_SCHEMA_VERSION,
            command_id: command_id.clone(),
            sequence,
            gateway_id: gateway_id.to_owned(),
            issued_at: now,
            expires_at,
            action: PeerAction::RemovePeer {
                public_key: client_public_key.to_owned(),
            },
        };
        let envelope =
            sign_command(&payload, signing_key, now).map_err(|_| ControlPlaneError::Signing)?;
        transaction
            .execute(
                "INSERT INTO gateway_commands (
                command_id, gateway_id, sequence, client_public_key,
                action, envelope, issued_at, expires_at, status
             ) VALUES (?1, ?2, ?3, ?4, 'remove', ?5, ?6, ?7, 'pending')",
                params![
                    command_id,
                    gateway_id,
                    sequence as i64,
                    client_public_key,
                    envelope,
                    now as i64,
                    expires_at as i64
                ],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        Ok(())
    }

    async fn get_client_lease(
        State(state): State<AppState>,
        headers: HeaderMap,
    ) -> ApiResult<Response<Body>> {
        let token = bearer_token(&headers)?;
        let token_hash = hash_token(&token);
        let database = state.database.clone();
        let directory = state.directory.clone();
        let signing_key = state.lease_signing_key.clone();
        let result = tokio::task::spawn_blocking(move || {
            issue_client_lease(database, directory, signing_key, &token_hash)
        })
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(map_control_plane_error)?;

        match result {
            LeaseResult::Pending => {
                let body = Json(PendingResponse {
                    status: "pending",
                    retry_after_secs: 2,
                });
                Ok((StatusCode::ACCEPTED, body).into_response())
            }
            LeaseResult::Ready(envelope) => {
                let body = Json(LeaseResponse { envelope });
                Ok((StatusCode::OK, body).into_response())
            }
            LeaseResult::Revoked => Err(ApiError::forbidden()),
        }
    }

    fn issue_client_lease(
        database: Arc<Mutex<Connection>>,
        directory: Arc<VerifiedDirectory>,
        signing_key: Arc<SigningKey>,
        token_hash: &str,
    ) -> Result<LeaseResult, ControlPlaneError> {
        let mut connection = database.lock().map_err(|_| ControlPlaneError::Database)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ControlPlaneError::Database)?;
        let row: Option<(
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<String>,
            String,
        )> = transaction
            .query_row(
                "SELECT gateway_id, public_key, ipv4_address, ipv6_address,
                    lease_sequence, lease_expires_at, lease_envelope, status
             FROM peers WHERE registration_token_hash = ?1",
                [token_hash],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ControlPlaneError::Database)?;
        let Some((gateway_id, public_key, ipv4, ipv6, sequence, expires, envelope, status)) = row
        else {
            return Err(ControlPlaneError::NotFound);
        };
        if status == "pending" || status == "revocation_pending" || status == "cleanup_pending" {
            transaction
                .commit()
                .map_err(|_| ControlPlaneError::Database)?;
            return Ok(LeaseResult::Pending);
        }
        if status != "active" {
            transaction
                .commit()
                .map_err(|_| ControlPlaneError::Database)?;
            return Ok(LeaseResult::Revoked);
        }
        let now = unix_time_now();
        if let Some(envelope) = envelope {
            if expires as u64 > now.saturating_add(LEASE_RENEW_BEFORE_SECS) {
                transaction
                    .commit()
                    .map_err(|_| ControlPlaneError::Database)?;
                return Ok(LeaseResult::Ready(envelope));
            }
        }

        let next_sequence = u64::try_from(sequence)
            .map_err(|_| ControlPlaneError::Database)?
            .checked_add(1)
            .ok_or(ControlPlaneError::Database)?;
        let expires_at = now.saturating_add(LEASE_LIFETIME_SECS);
        let payload = ClientLeasePayload {
            schema_version: freedom_provisioning::CLIENT_LEASE_SCHEMA_VERSION,
            sequence: next_sequence,
            gateway_id: gateway_id.clone(),
            client_public_key: public_key,
            client_ipv4_address: ipv4,
            client_ipv6_address: ipv6,
            issued_at: now,
            expires_at,
        };
        let envelope = sign_lease(&payload, &signing_key, now, &directory)
            .map_err(|_| ControlPlaneError::Signing)?;
        transaction
            .execute(
                "UPDATE peers SET lease_sequence = ?1, lease_expires_at = ?2, lease_envelope = ?3
             WHERE registration_token_hash = ?4",
                params![
                    next_sequence as i64,
                    expires_at as i64,
                    envelope,
                    token_hash
                ],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .commit()
            .map_err(|_| ControlPlaneError::Database)?;
        Ok(LeaseResult::Ready(envelope))
    }

    async fn revoke_client(
        State(state): State<AppState>,
        headers: HeaderMap,
    ) -> ApiResult<StatusCode> {
        let token = bearer_token(&headers)?;
        let token_hash = hash_token(&token);
        let database = state.database.clone();
        let command_key = state.command_signing_key.clone();
        tokio::task::spawn_blocking(move || revoke_in_database(database, command_key, &token_hash))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(map_control_plane_error)?;
        Ok(StatusCode::ACCEPTED)
    }

    fn revoke_in_database(
        database: Arc<Mutex<Connection>>,
        command_signing_key: Arc<SigningKey>,
        token_hash: &str,
    ) -> Result<(), ControlPlaneError> {
        let mut connection = database.lock().map_err(|_| ControlPlaneError::Database)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ControlPlaneError::Database)?;
        let row: Option<(String, String, String)> = transaction
        .query_row(
            "SELECT gateway_id, public_key, status FROM peers WHERE registration_token_hash = ?1",
            [token_hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| ControlPlaneError::Database)?;
        let Some((gateway_id, public_key, status)) = row else {
            return Err(ControlPlaneError::NotFound);
        };
        if status == "revocation_pending" || status == "cleanup_pending" {
            transaction
                .commit()
                .map_err(|_| ControlPlaneError::Database)?;
            return Ok(());
        }

        queue_remove_command(&transaction, &gateway_id, &public_key, &command_signing_key)?;
        transaction
            .execute(
                "UPDATE peers SET status = 'revocation_pending', lease_envelope = NULL
             WHERE public_key = ?1",
                [&public_key],
            )
            .map_err(|_| ControlPlaneError::Database)?;
        transaction
            .commit()
            .map_err(|_| ControlPlaneError::Database)?;
        Ok(())
    }

    fn allocate_unused_ipv4(
        network: Ipv4Net,
        server: Ipv4Addr,
        used: &HashSet<String>,
    ) -> Option<String> {
        let start = u32::from(network.network()).checked_add(1)?;
        let end = u32::from(network.broadcast());
        (start..end)
            .map(Ipv4Addr::from)
            .find(|address| *address != server && !used.contains(&address.to_string()))
            .map(|address| address.to_string())
    }

    fn allocate_unused_ipv6(
        network: Ipv6Net,
        server: Ipv6Addr,
        used: &HashSet<String>,
    ) -> Option<String> {
        let base = u128::from(network.network());
        (1..=MAX_ALLOC_CANDIDATES)
            .filter_map(|offset| base.checked_add(offset))
            .map(Ipv6Addr::from)
            .find(|address| {
                network.contains(address)
                    && *address != server
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && !used.contains(&address.to_string())
            })
            .map(|address| address.to_string())
    }

    async fn directory(State(state): State<AppState>) -> Response<Body> {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(state.directory_envelope.as_str().to_owned()))
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }

    async fn health() -> StatusCode {
        StatusCode::NO_CONTENT
    }

    fn router(state: AppState) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/v1/directory", get(directory))
            .route("/v1/challenges", get(issue_challenge))
            .route("/v1/register", post(register_client))
            .route("/v1/lease", post(get_client_lease))
            .route("/v1/revoke", post(revoke_client))
            .route(
                "/v1/gateways/{gateway_id}/commands",
                get(poll_gateway_command),
            )
            .route(
                "/v1/gateways/{gateway_id}/commands/{command_id}/ack",
                post(acknowledge_gateway_command),
            )
            .layer(DefaultBodyLimit::max(64 * 1024))
            .with_state(state)
    }

    pub async fn run() -> Result<(), String> {
        let config_path = std::env::args_os()
            .nth(1)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/freedom-control-plane/control-plane.toml"));
        let state = load_state(&config_path)?;
        let config_bytes = read_owner_only_file(&config_path, MAX_CONFIG_BYTES)?;
        let config_text = std::str::from_utf8(&config_bytes).map_err(|_| "invalid config")?;
        let config: ControlPlaneConfig =
            toml::from_str(config_text).map_err(|_| "invalid config")?;
        let listen_address: SocketAddr = config
            .listen_address
            .parse()
            .map_err(|_| "invalid listen address")?;
        let listener = TcpListener::bind(listen_address)
            .await
            .map_err(|_| "bind failed")?;
        axum::serve(listener, router(state))
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|_| "server failed")?;
        Ok(())
    }

    fn allocate_addresses(
        transaction: &Transaction<'_>,
        gateway: &freedom_config::Gateway,
    ) -> Result<(String, String), ControlPlaneError> {
        let mut used_ipv4 = HashSet::new();
        let mut used_ipv6 = HashSet::new();
        let mut statement = transaction
        .prepare(
            "SELECT ipv4_address, ipv6_address FROM peers
             WHERE gateway_id = ?1 AND status IN ('pending','active','revocation_pending','cleanup_pending','cleanup_failed','revocation_failed')",
        )
        .map_err(|_| ControlPlaneError::Database)?;
        let rows = statement
            .query_map([&gateway.id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| ControlPlaneError::Database)?;
        for row in rows {
            let (ipv4, ipv6) = row.map_err(|_| ControlPlaneError::Database)?;
            used_ipv4.insert(ipv4);
            used_ipv6.insert(ipv6);
        }
        drop(statement);

        let ipv4_network: Ipv4Net = gateway
            .client_ipv4_network
            .parse()
            .map_err(|_| ControlPlaneError::Invalid)?;
        let ipv6_network: Ipv6Net = gateway
            .client_ipv6_prefix
            .parse()
            .map_err(|_| ControlPlaneError::Invalid)?;
        let server_ipv4: Ipv4Addr = gateway
            .server_ipv4_address
            .parse()
            .map_err(|_| ControlPlaneError::Invalid)?;
        let server_ipv6: Ipv6Addr = gateway
            .server_ipv6_address
            .parse()
            .map_err(|_| ControlPlaneError::Invalid)?;
        let ipv4 = allocate_unused_ipv4(ipv4_network, server_ipv4, &used_ipv4)
            .ok_or(ControlPlaneError::NoAddresses)?;
        let ipv6 = allocate_unused_ipv6(ipv6_network, server_ipv6, &used_ipv6)
            .ok_or(ControlPlaneError::NoAddresses)?;
        Ok((ipv4, ipv6))
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() {
    if server::run().await.is_err() {
        eprintln!("freedom-control-plane: startup or runtime failure; check protected configuration and service permissions");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("freedom-control-plane is supported only on Unix server hosts.");
}
