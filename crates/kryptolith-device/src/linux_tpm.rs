//! Adapter for an explicitly pre-provisioned accessible P-256 TPM signing context.
//! Never initializes, clears, persists, evicts, or imports a TPM key.
use super::*;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn run(program: &str, args: &[&std::ffi::OsStr]) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(invalid(
                    "TPM/openssl operation failed; check context, tools and permissions",
                ))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid("TPM operation timed out"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}
// Strict DER SubjectPublicKeyInfo for uncompressed prime256v1.
fn parse_spki(b: &[u8]) -> io::Result<DevicePublic> {
    const PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    if b.len() != 91 || !b.starts_with(PREFIX) || b[26] != 4 {
        return Err(invalid("TPM key is not uncompressed P-256"));
    }
    Ok(DevicePublic::P256(b[26..].try_into().unwrap()))
}
fn der_signature(b: &[u8]) -> io::Result<[u8; 64]> {
    // Canonical short-length DER sequence of two positive integers.
    if b.len() < 8 || b.len() > 72 || b[0] != 0x30 || usize::from(b[1]) + 2 != b.len() {
        return Err(invalid("Invalid TPM ECDSA DER signature"));
    }
    let mut i = 2;
    let mut out = [0u8; 64];
    for off in [0, 32] {
        if b.get(i) != Some(&2) {
            return Err(invalid("Expected DER integer"));
        }
        let n = *b
            .get(i + 1)
            .ok_or_else(|| invalid("Truncated DER integer"))? as usize;
        i += 2;
        if !(1..=33).contains(&n) {
            return Err(invalid("Invalid scalar length"));
        }
        let s = b
            .get(i..i + n)
            .ok_or_else(|| invalid("Truncated DER scalar"))?;
        i += n;
        if s[0] & 0x80 != 0 || (n > 1 && s[0] == 0 && s[1] & 0x80 == 0) {
            return Err(invalid("Noncanonical scalar"));
        }
        let s = if n == 33 && s[0] == 0 { &s[1..] } else { s };
        if s.len() > 32 {
            return Err(invalid("Scalar too large"));
        }
        out[off + 32 - s.len()..off + 32].copy_from_slice(s);
    }
    if i != b.len() {
        return Err(invalid("Trailing DER signature data"));
    }
    Ok(out)
}
pub struct LinuxDevice {
    context: PathBuf,
    public: DevicePublic,
}
impl LinuxDevice {
    pub fn open(context: &Path) -> io::Result<Self> {
        if !Path::new("/dev/tpmrm0").exists() {
            return Err(invalid("TPM resource-manager device unavailable"));
        }
        if !std::fs::symlink_metadata(context)?.is_file() {
            return Err(invalid("Select an existing TPM context file"));
        }
        let context = context.canonicalize()?;
        let tmp = tempfile::tempdir()?;
        let pem = tmp.path().join("pub.pem");
        let der = tmp.path().join("pub.der");
        run(
            "/usr/bin/tpm2_readpublic",
            &[
                os("-T"),
                os("device:/dev/tpmrm0"),
                os("-c"),
                context.as_os_str(),
                os("-f"),
                os("pem"),
                os("-o"),
                pem.as_os_str(),
            ],
        )?;
        run(
            "/usr/bin/openssl",
            &[
                os("pkey"),
                os("-pubin"),
                os("-in"),
                pem.as_os_str(),
                os("-outform"),
                os("DER"),
                os("-out"),
                der.as_os_str(),
            ],
        )?;
        let public = parse_spki(&read_bounded(&der, 91)?)?;
        Ok(Self { context, public })
    }
}
impl DeviceSigner for LinuxDevice {
    fn public(&self) -> &DevicePublic {
        &self.public
    }
    fn sign_proof(&self, t: &ProofTranscript) -> io::Result<[u8; 64]> {
        if self.public.id() != t.device {
            return Err(invalid("Device ID mismatch"));
        }
        let tmp = tempfile::tempdir()?;
        let msg = tmp.path().join("challenge");
        let sig = tmp.path().join("sig.der");
        std::fs::write(&msg, t.encode())?;
        run(
            "/usr/bin/tpm2_sign",
            &[
                os("-T"),
                os("device:/dev/tpmrm0"),
                os("-c"),
                self.context.as_os_str(),
                os("-g"),
                os("sha256"),
                os("-s"),
                os("ecdsa"),
                os("-f"),
                os("plain"),
                os("-o"),
                sig.as_os_str(),
                msg.as_os_str(),
            ],
        )?;
        proof_for(self, t, der_signature(&read_bounded(&sig, 72)?)?)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_der_and_spki() {
        let b = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let sig = der_signature(&b).unwrap();
        assert_eq!(sig[31], 1);
        assert_eq!(sig[63], 2);
        assert!(der_signature(&b[..7]).is_err());
        assert!(der_signature(&[0x30, 6, 2, 1, 0x80, 2, 1, 1]).is_err());
        assert!(parse_spki(&[0; 91]).is_err());
        use ring::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
        };
        let rng = SystemRandom::new();
        let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk.as_ref(), &rng).unwrap();
        let mut spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        spki.extend(key.public_key().as_ref());
        let public = parse_spki(&spki).unwrap();
        let sig = key.sign(&rng, b"DER interoperability test").unwrap();
        let proof = der_signature(sig.as_ref()).unwrap();
        public.verify(b"DER interoperability test", &proof).unwrap();
        assert!(public.verify(b"altered", &proof).is_err());
    }
}
