#![deny(unsafe_op_in_unsafe_fn)]
//! Hardware-assisted root envelope: dedicated RSA key stays with provider,
//! KMS root is unwrapped into service memory. No plaintext temporary files.
//! Only the native PKCS#11 FFI module uses unsafe code.
use kryptolith_crypto as crypto;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAGIC: &[u8; 8] = b"KLTHWR01";
const HEADER: usize = 76;
const MAX_CIPHER: usize = 512;
const SHARE_MAGIC: &[u8; 8] = b"KLTRCV01";
const SHARE_LEN: usize = 57;
fn fail(s: &str) -> Box<dyn std::error::Error> {
    io::Error::other(s.to_owned()).into()
}
fn regular(p: &Path, max: usize) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(p)?.is_file() {
        return Err(fail("Expected regular file"));
    }
    let f = fs::File::open(p)?;
    if !f.metadata()?.is_file() || f.metadata()?.len() > max as u64 {
        return Err(fail("Invalid file length"));
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(fail("File exceeds maximum length"));
    }
    Ok(b)
}
fn publish(path: &Path, b: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let name = path
        .file_name()
        .ok_or_else(|| fail("Invalid destination"))?;
    let mut temp = tempfile::NamedTempFile::new_in(&parent)?;
    temp.write_all(b)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(parent.join(name))
        .map_err(|e| e.error)?;
    Ok(())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tpm2,
    Pkcs11,
}
impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Self::Tpm2 => 1,
            Self::Pkcs11 => 2,
        }
    }
    pub fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Self::Tpm2),
            2 => Ok(Self::Pkcs11),
            _ => Err(fail("Unknown root protector")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tpm2 => "tpm2",
            Self::Pkcs11 => "pkcs11",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub kind: Kind,
    pub fingerprint: [u8; 32],
}
impl Binding {
    pub fn validate(self) -> Result<Self> {
        if self.fingerprint == [0; 32] {
            return Err(fail("Invalid protector fingerprint"));
        }
        Ok(self)
    }
}
pub trait RootProtector {
    /// Must verify the actual provider identity & required key properties
    /// on all seal/open operations, not just configuration strings.
    fn binding(&self) -> Binding;
    fn wrap(&self, plain: &[u8; 64]) -> Result<Vec<u8>>;
    fn unwrap(&self, cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}
fn commitment(root: &crypto::Key) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Kryptolith hardware root secret v1\0");
    h.update(root.secret_bytes());
    h.finalize().into()
}
fn header(binding: Binding, root: &crypto::Key, len: usize) -> Result<Vec<u8>> {
    binding.validate()?;
    if !matches!(len, 256 | 384 | 512) {
        return Err(fail("Invalid RSA ciphertext length"));
    }
    let mut h = MAGIC.to_vec();
    h.push(binding.kind.code());
    h.push(0);
    h.extend((len as u16).to_le_bytes());
    h.extend(binding.fingerprint);
    h.extend(commitment(root));
    Ok(h)
}
fn context(binding: Binding, root: &crypto::Key) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Kryptolith hardware root context v1\0");
    h.update([binding.kind.code()]);
    h.update(binding.fingerprint);
    h.update(commitment(root));
    h.finalize().into()
}
pub fn protect(root: &crypto::Key, provider: &dyn RootProtector, out: &Path) -> Result<Binding> {
    // Check early; persist_noclobber still enforces no overwrite.
    if fs::symlink_metadata(out).is_ok() {
        return Err(fail("Envelope destination exists"));
    }
    let binding = provider.binding().validate()?;
    let mut payload = Zeroizing::new([0u8; 64]);
    payload[..32].copy_from_slice(root.secret_bytes());
    payload[32..].copy_from_slice(&context(binding, root));
    let cipher = provider.wrap(&payload)?;
    let mut data = header(binding, root, cipher.len())?;
    data.extend(cipher);
    // Verify a complete hardware round trip before publishing a new envelope.
    let checked = decode(&data, provider)?;
    if checked.secret_bytes() != root.secret_bytes() {
        return Err(fail("Protector round trip mismatch"));
    }
    publish(out, &data)?;
    Ok(binding)
}
fn decode(data: &[u8], provider: &dyn RootProtector) -> Result<crypto::Key> {
    if data.len() < HEADER
        || data.len() > HEADER + MAX_CIPHER
        || &data[..8] != MAGIC
        || data[9] != 0
    {
        return Err(fail("Invalid hardware envelope"));
    }
    let binding = Binding {
        kind: Kind::from_code(data[8])?,
        fingerprint: data[12..44].try_into()?,
    }
    .validate()?;
    let size = u16::from_le_bytes(data[10..12].try_into()?) as usize;
    if binding != provider.binding()
        || !matches!(size, 256 | 384 | 512)
        || data.len() != HEADER + size
    {
        return Err(fail("Hardware envelope/provider mismatch"));
    }
    let plain = provider.unwrap(&data[HEADER..])?;
    if plain.len() != 64 {
        return Err(fail("Unexpected unwrapped root length"));
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(&plain[..32]);
    let root = crypto::Key::from_secret(raw);
    if commitment(&root).as_slice() != &data[44..76]
        || context(binding, &root).as_slice() != &plain[32..]
    {
        return Err(fail("Hardware envelope authentication failed"));
    }
    Ok(root)
}
pub fn unlock(path: &Path, provider: &dyn RootProtector) -> Result<crypto::Key> {
    decode(
        &Zeroizing::new(regular(path, HEADER + MAX_CIPHER)?),
        provider,
    )
}
/// Reads nonsecret metadata only; does not establish trust or verify ciphertext.
pub fn envelope_binding(path: &Path) -> Result<Binding> {
    let d = Zeroizing::new(regular(path, HEADER + MAX_CIPHER)?);
    if d.len() < HEADER || &d[..8] != MAGIC || d[9] != 0 {
        return Err(fail("Invalid hardware envelope"));
    }
    let n = u16::from_le_bytes(d[10..12].try_into()?) as usize;
    if !matches!(n, 256 | 384 | 512) || d.len() != HEADER + n {
        return Err(fail("Invalid hardware envelope size"));
    }
    Binding {
        kind: Kind::from_code(d[8])?,
        fingerprint: d[12..44].try_into()?,
    }
    .validate()
}
#[derive(Debug, Deserialize)]
#[serde(tag = "provider", rename_all = "lowercase", deny_unknown_fields)]
pub enum Config {
    Tpm2 {
        handle: String,
        expected_fingerprint: String,
    },
    Pkcs11 {
        module: PathBuf,
        slot: u64,
        object_id: String,
        expected_fingerprint: String,
    },
}
fn hex32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(fail("Fingerprint must be 64 lowercase hex characters"));
    }
    Ok(hex::decode(s)?
        .try_into()
        .map_err(|_| fail("Invalid fingerprint"))?)
}
impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        Ok(serde_json::from_slice(&regular(path, 8192)?)?)
    }
    pub fn requires_pin(&self) -> bool {
        matches!(self, Self::Pkcs11 { .. })
    }
    pub fn provider(self, pin: Option<Zeroizing<String>>) -> Result<Box<dyn RootProtector>> {
        #[cfg(target_os = "linux")]
        {
            match self {
                Self::Tpm2 {
                    handle,
                    expected_fingerprint,
                } => {
                    if pin.is_some() {
                        return Err(fail("TPM provider does not accept a PIN in this version"));
                    }
                    Ok(Box::new(tpm2::Tpm::new(
                        &handle,
                        hex32(&expected_fingerprint)?,
                    )?))
                }
                Self::Pkcs11 {
                    module,
                    slot,
                    object_id,
                    expected_fingerprint,
                } => {
                    let pin = pin.ok_or_else(|| fail("PKCS#11 user PIN required"))?;
                    Ok(Box::new(pkcs11::Pkcs11::new(
                        module,
                        slot,
                        &object_id,
                        hex32(&expected_fingerprint)?,
                        pin,
                    )?))
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, pin);
            Err(fail(
                "Hardware providers currently supported on Linux only; no fallback",
            ))
        }
    }
}
#[cfg(target_os = "linux")]
pub mod pkcs11;
#[cfg(target_os = "linux")]
pub mod tpm2;
pub fn inspect_tpm(handle: &str) -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        Ok(hex::encode(tpm2::inspect(handle)?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = handle;
        Err(fail("TPM provider unavailable on this OS"))
    }
}
pub fn inspect_pkcs11(
    module: &Path,
    slot: u64,
    id: &str,
    pin: Zeroizing<String>,
) -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        Ok(hex::encode(pkcs11::inspect(module, slot, id, pin)?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (module, slot, id, pin);
        Err(fail("PKCS#11 provider unavailable on this OS"))
    }
}

/// Information-theoretic 2-of-2 XOR split of a new random backup password.
/// A single share is independent of the secret. No recovery passwords printed.
pub struct RecoveryPair {
    id: [u8; 16],
    a: Zeroizing<[u8; 32]>,
    b: Zeroizing<[u8; 32]>,
    password: Zeroizing<String>,
}
impl RecoveryPair {
    pub fn generate() -> Result<Self> {
        let id = crypto::random::<16>()?;
        let secret = Zeroizing::new(crypto::random::<32>()?);
        let a = Zeroizing::new(crypto::random::<32>()?);
        let mut b = Zeroizing::new([0; 32]);
        for i in 0..32 {
            b[i] = secret[i] ^ a[i]
        }
        Ok(Self {
            id,
            a,
            b,
            password: Zeroizing::new(hex::encode(&secret[..])),
        })
    }
    pub fn password(&self) -> &[u8] {
        self.password.as_bytes()
    }
    pub fn write(&self, first: &Path, second: &Path) -> Result<()> {
        if first == second
            || fs::symlink_metadata(first).is_ok()
            || fs::symlink_metadata(second).is_ok()
        {
            return Err(fail("Choose two NEW distinct recovery share paths"));
        }
        for (index, secret, path) in [(1u8, &self.a, first), (2u8, &self.b, second)] {
            let mut data = Zeroizing::new(Vec::with_capacity(SHARE_LEN));
            data.extend(SHARE_MAGIC);
            data.extend(self.id);
            data.push(index);
            data.extend(&secret[..]);
            publish(path, &data)?;
        }
        Ok(())
    }
}
fn read_share(p: &Path) -> Result<([u8; 16], u8, Zeroizing<[u8; 32]>)> {
    // Read secret directly into zeroizing buffer, unlike public metadata.
    if !fs::symlink_metadata(p)?.is_file() {
        return Err(fail("Expected regular recovery share"));
    }
    let mut f = fs::File::open(p)?;
    if !f.metadata()?.is_file() || f.metadata()?.len() != SHARE_LEN as u64 {
        return Err(fail("Invalid share size"));
    }
    let mut b = Zeroizing::new([0u8; SHARE_LEN]);
    f.read_exact(&mut b[..])?;
    if &b[..8] != SHARE_MAGIC || !matches!(b[24], 1 | 2) || f.read(&mut [0u8; 1])? != 0 {
        return Err(fail("Invalid recovery share"));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&b[25..]);
    Ok((b[8..24].try_into()?, b[24], secret))
}
pub fn recovery_password(first: &Path, second: &Path) -> Result<Zeroizing<String>> {
    let (a, i, x) = read_share(first)?;
    let (b, j, y) = read_share(second)?;
    if a != b || i == j {
        return Err(fail(
            "Shares must be from the same set and distinct indices",
        ));
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    for k in 0..32 {
        raw[k] = x[k] ^ y[k]
    }
    Ok(Zeroizing::new(hex::encode(&raw[..])))
}

#[cfg(test)]
mod rc1_tests;
