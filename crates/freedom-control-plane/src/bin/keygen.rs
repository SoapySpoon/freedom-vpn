#![forbid(unsafe_code)]

#[cfg(unix)]
fn main() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;
    use zeroize::{Zeroize, Zeroizing};

    fn write_new(path: &std::path::Path, content: &[u8]) -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "key file already exists or cannot be created")?;
        file.write_all(content)
            .and_then(|()| file.sync_all())
            .map_err(|_| "key file write failed")
    }

    fn run() -> Result<(), String> {
        let output = std::env::args_os()
            .nth(1)
            .map(PathBuf::from)
            .ok_or("usage: freedom-keygen <private-output-directory>")?;
        if !output.is_absolute() {
            return Err("output directory must be an absolute path".into());
        }
        fs::create_dir_all(&output).map_err(|_| "output directory could not be created")?;
        let metadata = fs::symlink_metadata(&output).map_err(|_| "output directory unavailable")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != nix::unistd::Uid::current().as_raw()
        {
            return Err("output directory ownership or type is unsafe".into());
        }
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700))
            .map_err(|_| "output directory permissions could not be set")?;

        for name in ["directory-root", "lease-signing", "gateway-command"] {
            let mut seed = Zeroizing::new([0_u8; 32]);
            OsRng.fill_bytes(&mut seed[..]);
            let signing_key = SigningKey::from_bytes(&seed);
            let public_key = STANDARD.encode(signing_key.verifying_key().to_bytes());
            let encoded_seed = Zeroizing::new(STANDARD.encode(&seed));
            let seed_text = Zeroizing::new(format!("{encoded_seed}\n"));
            let public_text = format!("{public_key}\n");
            write_new(&output.join(format!("{name}.seed")), seed_text.as_bytes())?;
            write_new(&output.join(format!("{name}.pub")), public_text.as_bytes())?;
            seed.zeroize();
            println!("{name}.pub = {public_key}");
        }
        println!("Private seeds were created with mode 0600. Keep directory-root.seed offline.");
        Ok(())
    }

    if run().is_err() {
        eprintln!("freedom-keygen: key generation failed; check output directory and permissions");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("freedom-keygen is supported only on Unix key-management hosts.");
}
