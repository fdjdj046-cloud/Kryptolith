//! Native Microsoft Platform Crypto Provider. No software KSP, no export of private material.
//! Windows/TPM runtime validation is required on a dedicated test device.
use super::*;
use std::ptr::null;
use windows_sys::Win32::Security::Cryptography::*;

struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}
fn status(code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Platform Crypto Provider failure (0x{:08x})",
            code as u32
        )))
    }
}
fn name(value: &str) -> io::Result<Vec<u16>> {
    if !value.starts_with("kryptolith-")
        || value.len() > 64
        || value.len() <= 11
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(invalid("Use a unique kryptolith-<id> key name"));
    }
    Ok(value.encode_utf16().chain(Some(0)).collect())
}
fn property(h: usize, p: windows_sys::core::PCWSTR) -> io::Result<u32> {
    let mut b = [0u8; 4];
    let mut len = 0u32;
    status(unsafe { NCryptGetProperty(h, p, b.as_mut_ptr(), 4, &mut len, 0) })?;
    if len != 4 {
        return Err(invalid("Invalid CNG property length"));
    }
    Ok(u32::from_le_bytes(b))
}
fn provider() -> io::Result<Handle> {
    let mut h = Handle(0);
    status(unsafe { NCryptOpenStorageProvider(&mut h.0, MS_PLATFORM_CRYPTO_PROVIDER, 0) })?;
    if property(h.0, NCRYPT_IMPL_TYPE_PROPERTY)? & NCRYPT_IMPL_HARDWARE_FLAG == 0 {
        return Err(invalid(
            "Platform provider did not report hardware implementation",
        ));
    }
    Ok(h)
}
pub struct WindowsDevice {
    key: Handle,
    _provider: Handle,
    public: DevicePublic,
}
impl WindowsDevice {
    pub fn create(label: &str) -> io::Result<Self> {
        let n = name(label)?;
        let provider = provider()?;
        let mut key = Handle(0);
        // No overwrite, no machine-wide key creation or private export.
        status(unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut key.0,
                BCRYPT_ECDSA_P256_ALGORITHM,
                n.as_ptr(),
                0,
                0,
            )
        })?;
        let usage = NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes();
        let policy = 0u32.to_le_bytes();
        status(unsafe {
            NCryptSetProperty(key.0, NCRYPT_KEY_USAGE_PROPERTY, usage.as_ptr(), 4, 0)
        })?;
        status(unsafe {
            NCryptSetProperty(key.0, NCRYPT_EXPORT_POLICY_PROPERTY, policy.as_ptr(), 4, 0)
        })?;
        status(unsafe { NCryptFinalizeKey(key.0, 0) })?;
        Self::finish(key, provider)
    }
    pub fn open(label: &str) -> io::Result<Self> {
        let n = name(label)?;
        let provider = provider()?;
        let mut key = Handle(0);
        status(unsafe { NCryptOpenKey(provider.0, &mut key.0, n.as_ptr(), 0, 0) })?;
        Self::finish(key, provider)
    }
    fn finish(key: Handle, provider: Handle) -> io::Result<Self> {
        if property(key.0, NCRYPT_EXPORT_POLICY_PROPERTY)? != 0 {
            return Err(invalid("Exportable key rejected"));
        }
        let mut b = [0u8; 72];
        let mut len = 0u32;
        status(unsafe {
            NCryptExportKey(
                key.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                null(),
                b.as_mut_ptr(),
                72,
                &mut len,
                0,
            )
        })?;
        if len != 72
            || u32::from_le_bytes(b[..4].try_into().unwrap()) != BCRYPT_ECDSA_PUBLIC_P256_MAGIC
            || b[4..8] != 32u32.to_le_bytes()
        {
            return Err(invalid("Expected ECDSA P-256 public key"));
        }
        let mut point = [0u8; 65];
        point[0] = 4;
        point[1..].copy_from_slice(&b[8..]);
        Ok(Self {
            key,
            _provider: provider,
            public: DevicePublic::P256(point),
        })
    }
}
impl DeviceSigner for WindowsDevice {
    fn public(&self) -> &DevicePublic {
        &self.public
    }
    fn sign_proof(&self, t: &ProofTranscript) -> io::Result<[u8; 64]> {
        if self.public.id() != t.device {
            return Err(invalid("Device ID mismatch"));
        }
        let digest = Sha256::digest(t.encode());
        let mut sig = [0u8; 64];
        let mut len = 0;
        status(unsafe {
            NCryptSignHash(
                self.key.0,
                null(),
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                64,
                &mut len,
                0,
            )
        })?;
        if len != 64 {
            return Err(invalid("Unexpected CNG signature size"));
        }
        proof_for(self, t, sig)
    }
}
