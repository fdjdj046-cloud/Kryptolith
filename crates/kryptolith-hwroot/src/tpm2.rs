#![forbid(unsafe_code)]
//! Linux tpm2-tools adapter. Existing persistent RSA OAEP decrypt key only;
//! no key creation, provisioning, eviction, clearing, or changes to TPM state.
use super::*;
use std::{
    ffi::OsStr,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const TCTI: &str = "device:/dev/tpmrm0";
const LABEL: &str = "kryptolith-root-v1";
fn handle(s: &str) -> Result<String> {
    if s.len() != 10 || !s.starts_with("0x") || !s[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(fail("Use an explicit persistent TPM handle 0x81......"));
    }
    let n = u32::from_str_radix(&s[2..], 16)?;
    if n >> 24 != 0x81 {
        return Err(fail("Not a persistent TPM handle"));
    }
    Ok(format!("0x{n:08x}"))
}
fn run(program: &str, args: &[&OsStr], input: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if input.len() > 512 {
        return Err(fail("TPM input exceeds bound"));
    }
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| fail("Trusted tpm2-tools executable unavailable"))?;
    let result = (|| -> Result<Zeroizing<Vec<u8>>> {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| fail("TPM stdin unavailable"))?;
        stdin.write_all(input)?;
        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(fail(
                        "TPM operation failed (key, authorisation, tools or permissions)",
                    ));
                }
                let mut out = Zeroizing::new(Vec::new());
                child
                    .stdout
                    .take()
                    .ok_or_else(|| fail("TPM stdout unavailable"))?
                    .take(limit as u64 + 1)
                    .read_to_end(&mut out)?;
                if out.len() > limit {
                    return Err(fail("TPM output exceeds bound"));
                }
                return Ok(out);
            }
            if Instant::now() >= deadline {
                return Err(fail("TPM operation timed out"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}
struct Cursor<'a> {
    bytes: &'a [u8],
    i: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .i
            .checked_add(n)
            .ok_or_else(|| fail("TPM public length overflow"))?;
        let b = self
            .bytes
            .get(self.i..end)
            .ok_or_else(|| fail("Truncated TPM public area"))?;
        self.i = end;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn sized(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(fail("Invalid TPM2B length"));
        }
        self.take(n)
    }
}
fn public_properties(bytes: &[u8]) -> Result<([u8; 32], usize)> {
    let mut c = Cursor { bytes, i: 0 };
    // TPM_ALG_RSA, TPM_ALG_SHA256.
    if c.u16()? != 1 || c.u16()? != 0x000b {
        return Err(fail("Require SHA-256 named RSA TPM key"));
    }
    let attrs = c.u32()?;
    // fixedTPM, fixedParent, sensitiveDataOrigin, decrypt; unrestricted, dedicated decrypt.
    let required = 0x2 | 0x10 | 0x20 | 0x20000;
    if attrs & required != required || attrs & (0x10000 | 0x40000) != 0 {
        return Err(fail(
            "Require fixed TPM-generated unrestricted dedicated RSA decrypt key",
        ));
    }
    c.sized(64)?; // public authorization policy, not interpreted as attestation.
    if c.u16()? != 0x0010 {
        return Err(fail("Require NULL symmetric definition"));
    }
    match c.u16()? {
        0x0017 => {
            if c.u16()? != 0x000b {
                return Err(fail("Require OAEP SHA-256 scheme"));
            }
        }
        _ => return Err(fail("Unexpected TPM RSA scheme")),
    }
    let bits = c.u16()? as usize;
    let exp = c.u32()?;
    if !matches!(bits, 2048 | 3072 | 4096) || !matches!(exp, 0 | 65537) {
        return Err(fail("Require RSA 2048/3072/4096, exponent 65537"));
    }
    let modulus = c.sized(512)?;
    if modulus.len() != bits / 8
        || modulus[0] & 0x80 == 0
        || modulus[modulus.len() - 1] & 1 == 0
        || c.i != bytes.len()
    {
        return Err(fail("Invalid TPM RSA public modulus"));
    }
    Ok((Sha256::digest(bytes).into(), bits / 8))
}
struct Checked {
    _tmp: tempfile::TempDir,
    serialized: PathBuf,
    identity: [u8; 32],
    size: usize,
}
fn checked(handle: &str) -> Result<Checked> {
    if !Path::new("/dev/tpmrm0").exists() {
        return Err(fail("Linux TPM resource manager /dev/tpmrm0 unavailable"));
    }
    let tmp = tempfile::tempdir()?;
    let public = tmp.path().join("public.tpmt");
    let name = tmp.path().join("name");
    let serialized = tmp.path().join("handle");
    run(
        "/usr/bin/tpm2_readpublic",
        &[
            os("-T"),
            os(TCTI),
            os("-c"),
            os(handle),
            os("-f"),
            os("tpmt"),
            os("-o"),
            public.as_os_str(),
            os("-n"),
            name.as_os_str(),
            os("-t"),
            serialized.as_os_str(),
        ],
        &[],
        8192,
    )?;
    let (identity, size) = public_properties(&regular(&public, 1024)?)?;
    let n = regular(&name, 128)?;
    // tpm2-tools versions use raw TPM name or sized TPM2B_NAME encoding.
    let raw = if n.len() == 36 && n[..2] == [0, 34] {
        &n[2..]
    } else {
        &n[..]
    };
    if raw.len() != 34 || raw[..2] != [0, 0x0b] || raw[2..] != identity {
        return Err(fail("TPM name does not equal SHA-256 of public area"));
    }
    if regular(&serialized, 4096)?.is_empty() {
        return Err(fail("Missing serialized TPM handle"));
    }
    Ok(Checked {
        _tmp: tmp,
        serialized,
        identity,
        size,
    })
}
pub fn inspect(value: &str) -> Result<[u8; 32]> {
    Ok(checked(&handle(value)?)?.identity)
}
pub struct Tpm {
    handle: String,
    binding: Binding,
}
impl Tpm {
    pub fn new(value: &str, expected: [u8; 32]) -> Result<Self> {
        let handle = handle(value)?;
        let binding = Binding {
            kind: Kind::Tpm2,
            fingerprint: expected,
        }
        .validate()?;
        let this = Self { handle, binding };
        this.verify()?;
        Ok(this)
    }
    fn verify(&self) -> Result<Checked> {
        let c = checked(&self.handle)?;
        if c.identity != self.binding.fingerprint {
            return Err(fail("TPM object identity changed or wrong handle"));
        }
        Ok(c)
    }
    fn rsa(&self, input: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
        let c = self.verify()?;
        if (decrypt && input.len() != c.size) || (!decrypt && input.len() != 64) {
            return Err(fail("TPM RSA input length mismatch"));
        }
        // No root in command args or filesystem. Trusted persistent key auth
        // is configured outside Kryptolith; this adapter supports empty auth.
        let out = run(
            if decrypt {
                "/usr/bin/tpm2_rsadecrypt"
            } else {
                "/usr/bin/tpm2_rsaencrypt"
            },
            &[
                os("-T"),
                os(TCTI),
                os("-c"),
                c.serialized.as_os_str(),
                os("-s"),
                os("null"),
                os("-l"),
                os(LABEL),
            ],
            input,
            512,
        )?;
        if out.len() != if decrypt { 64 } else { c.size } {
            return Err(fail("Unexpected TPM RSA result length"));
        }
        Ok(out)
    }
}
impl RootProtector for Tpm {
    fn binding(&self) -> Binding {
        self.binding
    }
    fn wrap(&self, plain: &[u8; 64]) -> Result<Vec<u8>> {
        Ok(self.rsa(plain, false)?.to_vec())
    }
    fn unwrap(&self, cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.rsa(cipher, true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(1u16.to_be_bytes());
        p.extend(0xbu16.to_be_bytes());
        p.extend((0x2u32 | 0x10 | 0x20 | 0x20000).to_be_bytes());
        p.extend(0u16.to_be_bytes());
        p.extend(0x10u16.to_be_bytes());
        p.extend(0x17u16.to_be_bytes());
        p.extend(0xbu16.to_be_bytes());
        p.extend(2048u16.to_be_bytes());
        p.extend(0u32.to_be_bytes());
        p.extend(256u16.to_be_bytes());
        p.extend([0x91; 256]);
        p
    }
    #[test]
    fn strict_public_and_handle() {
        let p = fixture();
        assert_eq!(public_properties(&p).unwrap().1, 256);
        assert!(public_properties(&p[..p.len() - 1]).is_err());
        let mut bad = p.clone();
        bad[7] &= !2;
        assert!(public_properties(&bad).is_err());
        let mut bad = p.clone();
        bad[5] |= 1;
        assert!(public_properties(&bad).is_err());
        assert_eq!(handle("0x81000001").unwrap(), "0x81000001");
        assert!(handle("0x80000001").is_err());
        assert!(handle("path/to/key").is_err());
    }
}
