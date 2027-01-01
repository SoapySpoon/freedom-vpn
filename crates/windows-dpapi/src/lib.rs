#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Narrow Windows DPAPI wrapper compatible with WireGuard for Windows
//! encrypted tunnel configuration files.
//!
//! The description string is significant: WireGuard uses the tunnel name as
//! the DPAPI description and checks it when decrypting .conf.dpapi files.
//! This crate intentionally uses CurrentUser DPAPI scope (no
//! CRYPTPROTECT_LOCAL_MACHINE flag), matching the official WireGuard client.
//!
//! The unsafe code is confined to this crate and to calls into the documented
//! Windows DPAPI allocation/freeing contract. Other workspace crates continue
//! to forbid unsafe code.

use std::fmt;
use zeroize::Zeroizing;

pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_ENCRYPTED_BYTES: usize = 512 * 1024;
pub const MAX_TUNNEL_NAME_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiError {
    UnsupportedPlatform,
    InvalidTunnelName,
    EmptyInput,
    InputTooLarge,
    WindowsApi(u32),
    InvalidOutput,
    DescriptionMissing,
    DescriptionMismatch,
}

impl fmt::Display for DpapiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => formatter.write_str("DPAPI is only available on Windows"),
            Self::InvalidTunnelName => formatter.write_str("invalid tunnel name"),
            Self::EmptyInput => formatter.write_str("DPAPI input must not be empty"),
            Self::InputTooLarge => formatter.write_str("DPAPI input exceeds the configured limit"),
            Self::WindowsApi(code) => write!(formatter, "Windows DPAPI failed with error {code}"),
            Self::InvalidOutput => formatter.write_str("Windows DPAPI returned invalid output"),
            Self::DescriptionMissing => formatter.write_str("DPAPI output has no description"),
            Self::DescriptionMismatch => {
                formatter.write_str("DPAPI description does not match tunnel name")
            }
        }
    }
}

impl std::error::Error for DpapiError {}

/// Encrypt plaintext as a WireGuard-compatible .conf.dpapi payload.
///
/// The caller must run under the same Windows account as the WireGuard tunnel
/// service that will decrypt the result. For the official Local System tunnel
/// service, this means encryption must also run as Local System.
#[cfg(windows)]
pub fn protect_for_wireguard(plaintext: &[u8], tunnel_name: &str) -> Result<Vec<u8>, DpapiError> {
    imp::protect(plaintext, tunnel_name)
}

/// Decrypt a WireGuard-compatible .conf.dpapi payload and verify its embedded
/// DPAPI description matches the expected tunnel name. Plaintext is returned
/// in a Zeroizing buffer.
#[cfg(windows)]
pub fn unprotect_for_wireguard(
    encrypted: &[u8],
    tunnel_name: &str,
) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    imp::unprotect(encrypted, tunnel_name)
}

#[cfg(not(windows))]
pub fn protect_for_wireguard(_plaintext: &[u8], _tunnel_name: &str) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub fn unprotect_for_wireguard(
    _encrypted: &[u8],
    _tunnel_name: &str,
) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(any(windows, test))]
fn validate_input(input: &[u8], maximum: usize) -> Result<(), DpapiError> {
    if input.is_empty() {
        return Err(DpapiError::EmptyInput);
    }
    if input.len() > maximum {
        return Err(DpapiError::InputTooLarge);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn validate_tunnel_name(name: &str) -> Result<(), DpapiError> {
    if name.is_empty()
        || name.len() > MAX_TUNNEL_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(DpapiError::InvalidTunnelName);
    }
    Ok(())
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    struct LocalBuffer {
        pointer: *mut u8,
        length: usize,
        wipe_before_free: bool,
    }

    impl LocalBuffer {
        fn new(pointer: *mut u8, length: usize, wipe_before_free: bool) -> Self {
            Self {
                pointer,
                length,
                wipe_before_free,
            }
        }

        fn as_slice(&self) -> Result<&[u8], DpapiError> {
            if self.pointer.is_null() || self.length == 0 {
                return Err(DpapiError::InvalidOutput);
            }
            // SAFETY: The pointer and length are returned by DPAPI and remain
            // valid until LocalFree. The buffer is read-only for this borrow.
            Ok(unsafe { std::slice::from_raw_parts(self.pointer, self.length) })
        }

        fn copy_secret(&self) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
            Ok(Zeroizing::new(self.as_slice()?.to_vec()))
        }
    }

    impl Drop for LocalBuffer {
        fn drop(&mut self) {
            if self.pointer.is_null() {
                return;
            }
            if self.wipe_before_free && self.length > 0 {
                // SAFETY: DPAPI allocated this writable output buffer and
                // length is the exact cbData returned by DPAPI.
                let bytes = unsafe { std::slice::from_raw_parts_mut(self.pointer, self.length) };
                zeroize::Zeroize::zeroize(bytes);
            }
            // SAFETY: DPAPI output buffers are allocated with LocalAlloc and
            // must be released with LocalFree exactly once.
            unsafe {
                LocalFree(self.pointer.cast());
            }
        }
    }

    fn description_units(name: &str) -> Vec<u16> {
        name.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn validate_name(name: &str) -> Result<(), DpapiError> {
        validate_tunnel_name(name)
    }

    pub(super) fn protect(plaintext: &[u8], tunnel_name: &str) -> Result<Vec<u8>, DpapiError> {
        validate_input(plaintext, MAX_CONFIG_BYTES)?;
        validate_name(tunnel_name)?;

        let description = description_units(tunnel_name);
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len()).map_err(|_| DpapiError::InputTooLarge)?,
            // CryptProtectData does not mutate the input buffer.
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        // SAFETY: input points to plaintext for cbData bytes; description is
        // NUL-terminated and remains alive for the call; optional entropy,
        // reserved, and prompt pointers are null as documented; output is a
        // valid writable out-parameter. DPAPI allocates output with LocalAlloc.
        let succeeded = unsafe {
            CryptProtectData(
                &input,
                description.as_ptr(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };

        if succeeded == 0 {
            if !output.pbData.is_null() {
                let buffer = LocalBuffer::new(output.pbData, output.cbData as usize, false);
                drop(buffer);
            }
            // SAFETY: GetLastError has no preconditions.
            return Err(DpapiError::WindowsApi(unsafe { GetLastError() }));
        }

        let buffer = LocalBuffer::new(output.pbData, output.cbData as usize, false);
        let encrypted = buffer.as_slice()?.to_vec();
        if encrypted.len() > MAX_ENCRYPTED_BYTES {
            return Err(DpapiError::InputTooLarge);
        }
        Ok(encrypted)
    }

    pub(super) fn unprotect(
        encrypted: &[u8],
        tunnel_name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        validate_input(encrypted, MAX_ENCRYPTED_BYTES)?;
        validate_name(tunnel_name)?;

        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(encrypted.len()).map_err(|_| DpapiError::InputTooLarge)?,
            pbData: encrypted.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let mut output_description: *mut u16 = null_mut();

        // SAFETY: input points to encrypted for cbData bytes; output and
        // description are valid out-parameters; all optional pointers are
        // null; DPAPI allocates both output buffers with LocalAlloc.
        let succeeded = unsafe {
            CryptUnprotectData(
                &input,
                &mut output_description,
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };

        if succeeded == 0 {
            if !output.pbData.is_null() {
                drop(LocalBuffer::new(
                    output.pbData,
                    output.cbData as usize,
                    true,
                ));
            }
            if !output_description.is_null() {
                // SAFETY: DPAPI allocated this description string with LocalAlloc.
                unsafe {
                    LocalFree(output_description.cast());
                }
            }
            // SAFETY: GetLastError has no preconditions.
            return Err(DpapiError::WindowsApi(unsafe { GetLastError() }));
        }

        let plaintext = LocalBuffer::new(output.pbData, output.cbData as usize, true);
        if output.cbData as usize > MAX_CONFIG_BYTES {
            return Err(DpapiError::InputTooLarge);
        }
        if output_description.is_null() {
            return Err(DpapiError::DescriptionMissing);
        }

        // SAFETY: DPAPI returns a LocalAlloc-allocated NUL-terminated UTF-16
        // description. The tunnel name is restricted to short ASCII text.
        let description_matches = unsafe {
            let expected = description_units(tunnel_name);
            let mut index = 0_usize;
            loop {
                if index >= expected.len() {
                    break false;
                }
                let actual_unit = *output_description.add(index);
                if actual_unit != expected[index] {
                    break false;
                }
                if actual_unit == 0 {
                    break true;
                }
                index += 1;
            }
        };

        // SAFETY: DPAPI allocated this description string with LocalAlloc.
        unsafe {
            LocalFree(output_description.cast());
        }

        if !description_matches {
            return Err(DpapiError::DescriptionMismatch);
        }

        plaintext.copy_secret()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tunnel_name() {
        assert!(validate_tunnel_name("freedom-1").is_ok());
        assert_eq!(
            validate_tunnel_name("../freedom"),
            Err(DpapiError::InvalidTunnelName)
        );
    }

    #[test]
    fn rejects_empty_and_oversized_inputs() {
        assert_eq!(validate_input(&[], 8), Err(DpapiError::EmptyInput));
        assert_eq!(
            validate_input(&[0_u8; 9], 8),
            Err(DpapiError::InputTooLarge)
        );
    }

    #[cfg(windows)]
    #[test]
    fn wireguard_dpapi_round_trip_checks_description() {
        let plaintext = b"[Interface]\nPrivateKey = test-only\n";
        let encrypted = protect_for_wireguard(plaintext, "freedom-test").unwrap();
        let decrypted = unprotect_for_wireguard(&encrypted, "freedom-test").unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
        assert_eq!(
            unprotect_for_wireguard(&encrypted, "wrong-name").unwrap_err(),
            DpapiError::DescriptionMismatch
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_platform_fails_closed() {
        assert_eq!(
            protect_for_wireguard(b"test", "freedom"),
            Err(DpapiError::UnsupportedPlatform)
        );
    }
}
