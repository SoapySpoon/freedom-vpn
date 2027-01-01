#![forbid(unsafe_code)]

//! Derive the public Ed25519 key from a raw 32-byte offline signing seed.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

fn main() {
    if let Err(error) = run() {
        eprintln!("freedom-directory-pubkey: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.len() != 1 {
        return Err("usage: freedom-directory-pubkey <offline-signing-key.raw>".into());
    }

    let key_path = Path::new(&arguments[0]);
    let metadata = std::fs::metadata(key_path)?;
    if metadata.len() != 32 {
        return Err("offline signing key file must contain exactly 32 raw bytes".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                "offline signing key file permissions must deny group and other access".into(),
            );
        }
    }

    let mut file = File::open(key_path)?;
    let mut seed = Zeroizing::new([0_u8; 32]);
    file.read_exact(&mut *seed)?;
    let signing_key = SigningKey::from_bytes(&*seed);
    println!(
        "{}",
        STANDARD.encode(signing_key.verifying_key().to_bytes())
    );
    Ok(())
}
