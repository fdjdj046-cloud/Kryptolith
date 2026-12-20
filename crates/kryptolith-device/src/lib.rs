//! Purpose-limited device proof of possession. Hardware providers are explicit; no fallback.
//! A public key proves possession, never TPM provenance without separate attestation.
use kryptolith_crypto as crypto;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;

const KEY_MAGIC: &[u8; 8] = b"KLTDEVK1";
const PUBLIC_MAGIC: &[u8; 8] = b"KLTDEV01";
pub const MAX_PUBLIC: usize = 74;
pub const PROOF_SIZE: usize = 64;

fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn crypt(e: crypto::CryptoError) -> io::Error {
    io::Error::other(e)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePublic {
    Ed25519([u8; 32]),
    P256([u8; 65]),
}
impl DevicePublic {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = PUBLIC_MAGIC.to_vec();
        match self {
            Self::Ed25519(v) => {
                b.push(1);
                b.extend(v)
            }
            Self::P256(v) => {
                b.push(2);
                b.extend(v)
            }
        }
        b
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() < 9 || &b[..8] != PUBLIC_MAGIC {
            return Err(invalid("Invalid device public key"));
        }
        match (b[8], b.len()) {
            (1, 41) => Ok(Self::Ed25519(b[9..].try_into().unwrap())),
            (2, 74) if b[9] == 4 => Ok(Self::P256(b[9..].try_into().unwrap())),
            _ => Err(invalid("Unsupported device key algorithm or size")),
        }
    }
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
    pub fn verify(&self, message: &[u8], proof: &[u8; 64]) -> io::Result<()> {
        match self {
            Self::Ed25519(key) => crypto::verify_signature(key, message, proof)
                .map_err(|_| invalid("Device proof invalid")),
            Self::P256(key) => ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                key,
            )
            .verify(message, proof)
            .map_err(|_| invalid("Device proof invalid")),
        }
    }
}
/// Sign only the application-specific proof bytes, never accept arbitrary user messages at the CLI.
pub trait DeviceSigner {
    fn public(&self) -> &DevicePublic;
    fn sign_proof(&self, transcript: &ProofTranscript) -> io::Result<[u8; 64]>;
}
#[derive(Clone, Copy, Debug)]
pub struct ProofTranscript {
    pub online: bool,
    pub server: [u8; 16],
    pub license: [u8; 16],
    pub digest: [u8; 32],
    pub device: [u8; 32],
    pub nonce: [u8; 32],
}
impl ProofTranscript {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = b"Kryptolith device proof v1\0".to_vec();
        b.push(u8::from(self.online));
        b.extend(self.server);
        b.extend(self.license);
        b.extend(self.digest);
        b.extend(self.device);
        b.extend(self.nonce);
        b
    }
}
fn proof_for(
    signer: &dyn DeviceSigner,
    transcript: &ProofTranscript,
    proof: [u8; 64],
) -> io::Result<[u8; 64]> {
    if signer.public().id() != transcript.device {
        return Err(invalid("Device ID mismatch"));
    }
    signer.public().verify(&transcript.encode(), &proof)?;
    Ok(proof)
}
pub fn read_bounded(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("Expected regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > max as u64 {
        return Err(invalid("Invalid device file size"));
    }
    let mut b = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(invalid("Device file too large"));
    }
    Ok(b)
}
fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Invalid destination"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let mut tmp = NamedTempFile::new_in(&parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(parent.join(name))
        .map_err(|e| e.error)?;
    Ok(())
}
pub fn read_public(path: &Path) -> io::Result<DevicePublic> {
    DevicePublic::decode(&read_bounded(path, MAX_PUBLIC)?)
}
pub fn export_public(signer: &dyn DeviceSigner, path: &Path) -> io::Result<[u8; 32]> {
    publish(path, &signer.public().encode())?;
    Ok(signer.public().id())
}
pub fn generate_software(path: &Path, password: &[u8]) -> io::Result<()> {
    if std::str::from_utf8(password)
        .map_err(|_| invalid("Password UTF-8 required"))?
        .chars()
        .count()
        < 12
    {
        return Err(invalid("Use at least 12 password characters"));
    }
    let seed = crypto::Key::generate().map_err(crypt)?;
    let salt = crypto::random::<16>().map_err(crypt)?;
    let nonce = crypto::random::<24>().map_err(crypt)?;
    let kek = crypto::Key::derive(password, &salt).map_err(crypt)?;
    let mut bytes = KEY_MAGIC.to_vec();
    bytes.extend(salt);
    bytes.extend(nonce);
    bytes.extend(crypto::wrap(&seed, &kek, &nonce, &bytes).map_err(crypt)?);
    publish(path, &bytes)
}
pub struct SoftwareDevice {
    signer: crypto::SigningKey,
    public: DevicePublic,
}
impl SoftwareDevice {
    pub fn open(path: &Path, password: &[u8]) -> io::Result<Self> {
        let b = read_bounded(path, 96)?;
        if b.len() != 96 || &b[..8] != KEY_MAGIC {
            return Err(invalid("Invalid software device key"));
        }
        let kek = crypto::Key::derive(password, b[8..24].try_into().unwrap()).map_err(crypt)?;
        let seed = crypto::unwrap(
            b[48..].try_into().unwrap(),
            &kek,
            b[24..48].try_into().unwrap(),
            &b[..48],
        )
        .map_err(crypt)?;
        let signer = crypto::SigningKey::from_seed(&seed).map_err(crypt)?;
        let public = DevicePublic::Ed25519(signer.public_key());
        Ok(Self { signer, public })
    }
}
impl DeviceSigner for SoftwareDevice {
    fn public(&self) -> &DevicePublic {
        &self.public
    }
    fn sign_proof(&self, t: &ProofTranscript) -> io::Result<[u8; 64]> {
        if self.public.id() != t.device {
            return Err(invalid("Device ID mismatch"));
        }
        proof_for(self, t, self.signer.sign(&t.encode()).map_err(crypt)?)
    }
}

#[cfg(target_os = "linux")]
mod linux_tpm;
#[cfg(windows)]
mod windows_tpm;

pub fn create_windows_device(name: &str) -> io::Result<Box<dyn DeviceSigner>> {
    #[cfg(windows)]
    {
        return Ok(Box::new(windows_tpm::WindowsDevice::create(name)?));
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Err(invalid("Windows TPM provider unavailable on this platform"))
    }
}
pub fn open_provider(
    provider: &str,
    locator: &str,
    password: &[u8],
) -> io::Result<Box<dyn DeviceSigner>> {
    match provider {
        "software" => Ok(Box::new(SoftwareDevice::open(
            Path::new(locator),
            password,
        )?)),
        "windows-tpm" => {
            if !password.is_empty() {
                return Err(invalid(
                    "Windows TPM uses OS key authorization, not a software password",
                ));
            }
            #[cfg(windows)]
            {
                return Ok(Box::new(windows_tpm::WindowsDevice::open(locator)?));
            }
            #[cfg(not(windows))]
            {
                Err(invalid("Windows TPM provider unavailable on this platform"))
            }
        }
        "linux-tpm" => {
            if !password.is_empty() {
                return Err(invalid(
                    "Linux TPM adapter requires an existing accessible key, not password arguments",
                ));
            }
            #[cfg(target_os = "linux")]
            {
                return Ok(Box::new(linux_tpm::LinuxDevice::open(Path::new(locator))?));
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(invalid("Linux TPM provider unavailable on this platform"))
            }
        }
        _ => Err(invalid("Unknown provider; no fallback")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_device_proof_and_domain() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("test.kdkey");
        let p = dir.path().join("test.kdev");
        let password = b"public test password 123";
        generate_software(&k, password).unwrap();
        assert!(generate_software(&k, password).is_err());
        assert!(SoftwareDevice::open(&k, b"wrong").is_err());
        let signer = SoftwareDevice::open(&k, password).unwrap();
        let id = export_public(&signer, &p).unwrap();
        assert_eq!(read_public(&p).unwrap().id(), id);
        assert!(export_public(&signer, &p).is_err());
        let mut t = ProofTranscript {
            online: true,
            server: [1; 16],
            license: [2; 16],
            digest: [3; 32],
            device: id,
            nonce: [4; 32],
        };
        let sig = signer.sign_proof(&t).unwrap();
        signer.public().verify(&t.encode(), &sig).unwrap();
        t.nonce[0] ^= 1;
        assert!(signer.public().verify(&t.encode(), &sig).is_err());
        t.nonce[0] ^= 1;
        t.online = false;
        assert!(signer.public().verify(&t.encode(), &sig).is_err());
        t.device[0] ^= 1;
        assert!(signer.sign_proof(&t).is_err());
        let mut b = signer.public().encode();
        b.push(0);
        assert!(DevicePublic::decode(&b).is_err());
        assert!(open_provider("unknown", "", b"").is_err());
    }
    #[test]
    fn p256_verifier_interop() {
        use ring::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
        };
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap();
        let public = DevicePublic::P256(key.public_key().as_ref().try_into().unwrap());
        let sig = key.sign(&rng, b"public test").unwrap();
        public
            .verify(b"public test", sig.as_ref().try_into().unwrap())
            .unwrap();
        assert!(public
            .verify(b"wrong", sig.as_ref().try_into().unwrap())
            .is_err());
    }
}

#[cfg(test)]
mod rc1_tests;
