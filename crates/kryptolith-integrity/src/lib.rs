#![forbid(unsafe_code)]
//! Detached file signatures and explicit offline/online license claims.
//! No executable loader, no process instrumentation, no embedded issuer secret.
use kryptolith_crypto as crypto;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const KEY_MAGIC: &[u8; 8] = b"KLTKEY01";
const PUB_MAGIC: &[u8; 8] = b"KLTPUB01";
const SIG_MAGIC: &[u8; 8] = b"KLTSIG01";
const LIC_MAGIC: &[u8; 8] = b"KLTLIC01";
const BOUND_MAGIC: &[u8; 8] = b"KLTLIC02";
const KEY_LEN: usize = 96;
const SIG_LEN: usize = 112;
const LIC_MAX: usize = 187;
const BOUND_MAX: usize = 219;
const MAX_VALIDITY: u64 = 366 * 86400;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn crypt(e: crypto::CryptoError) -> io::Error {
    io::Error::other(e)
}

pub fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("System clock before epoch"))?
        .as_secs())
}
fn regular(path: &Path) -> io::Result<File> {
    // Reject special files/symlinks in normal use. Hostile concurrent path changes are out of scope.
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("Expected a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("Expected a regular file"));
    }
    Ok(file)
}
fn bounded(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let file = regular(path)?;
    if file.metadata()?.len() > max as u64 {
        return Err(invalid("Document exceeds maximum length"));
    }
    let mut buffer = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut buffer)?;
    if buffer.len() > max {
        return Err(invalid("Document exceeds maximum length"));
    }
    Ok(buffer)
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
    let dest = parent.join(name);
    let mut tmp = NamedTempFile::new_in(&parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(dest).map_err(|e| e.error)?;
    Ok(())
}
pub fn generate_key(path: &Path, password: &[u8]) -> io::Result<()> {
    if std::str::from_utf8(password)
        .map_err(|_| invalid("Password must be UTF-8"))?
        .chars()
        .count()
        < 12
    {
        return Err(invalid("Use a password of at least 12 characters"));
    }
    let seed = crypto::Key::generate().map_err(crypt)?;
    let salt = crypto::random::<16>().map_err(crypt)?;
    let nonce = crypto::random::<24>().map_err(crypt)?;
    let kek = crypto::Key::derive(password, &salt).map_err(crypt)?;
    let mut file = Vec::with_capacity(KEY_LEN);
    file.extend(KEY_MAGIC);
    file.extend(salt);
    file.extend(nonce);
    let ciphertext = crypto::wrap(&seed, &kek, &nonce, &file).map_err(crypt)?;
    file.extend(ciphertext);
    publish(path, &file)
}
fn load_signer(path: &Path, password: &[u8]) -> io::Result<crypto::SigningKey> {
    let file = bounded(path, KEY_LEN)?;
    if file.len() != KEY_LEN || &file[..8] != KEY_MAGIC {
        return Err(invalid("Invalid encrypted signer format"));
    }
    let salt = file[8..24].try_into().unwrap();
    let nonce = file[24..48].try_into().unwrap();
    let kek = crypto::Key::derive(password, &salt).map_err(crypt)?;
    let seed = crypto::unwrap(file[48..96].try_into().unwrap(), &kek, &nonce, &file[..48])
        .map_err(crypt)?;
    crypto::SigningKey::from_seed(&seed).map_err(crypt)
}
pub fn export_public(key: &Path, out: &Path, password: &[u8]) -> io::Result<()> {
    let signer = load_signer(key, password)?;
    let mut bytes = PUB_MAGIC.to_vec();
    bytes.extend(signer.public_key());
    publish(out, &bytes)
}
pub fn read_public(path: &Path) -> io::Result<[u8; 32]> {
    let bytes = bounded(path, 40)?;
    if bytes.len() != 40 || &bytes[..8] != PUB_MAGIC {
        return Err(invalid("Invalid public key format"));
    }
    Ok(bytes[8..].try_into().unwrap())
}
pub fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub fn file_digest(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let mut file = regular(path)?;
    let before = file.metadata()?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 * 1024];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .ok_or_else(|| invalid("File length overflow"))?;
        hash.update(&buf[..n]);
    }
    let after = file.metadata()?;
    if before.len() != count
        || after.len() != count
        || before.modified().ok() != after.modified().ok()
    {
        return Err(invalid("File changed during hashing"));
    }
    Ok((count, hash.finalize().into()))
}
pub fn sign_file(input: &Path, key: &Path, out: &Path, password: &[u8]) -> io::Result<u64> {
    let signer = load_signer(key, password)?;
    let (size, digest) = file_digest(input)?;
    let mut bytes = SIG_MAGIC.to_vec();
    bytes.extend(size.to_le_bytes());
    bytes.extend(digest);
    let sig = signer.sign(&bytes).map_err(crypt)?;
    bytes.extend(sig);
    publish(out, &bytes)?;
    Ok(size)
}
pub fn verify_file(input: &Path, manifest: &Path, public: &Path) -> io::Result<u64> {
    let bytes = bounded(manifest, SIG_LEN)?;
    if bytes.len() != SIG_LEN || &bytes[..8] != SIG_MAGIC {
        return Err(invalid("Invalid signature manifest"));
    }
    let pubkey = read_public(public)?;
    crypto::verify_signature(&pubkey, &bytes[..48], bytes[48..].try_into().unwrap())
        .map_err(|_| invalid("File manifest signature invalid"))?;
    let (size, digest) = file_digest(input)?;
    if size != u64::from_le_bytes(bytes[8..16].try_into().unwrap())
        || digest.as_slice() != &bytes[16..48]
    {
        return Err(invalid("File does not match signed manifest"));
    }
    Ok(size)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Offline,
    Online,
}
#[derive(Clone, Debug)]
pub struct Claims {
    pub id: [u8; 16],
    pub server: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub product: String,
    pub subject: String,
    pub mode: Mode,
    pub device: Option<[u8; 32]>,
}
#[derive(Clone, Debug)]
pub struct VerifiedLicense {
    pub claims: Claims,
    pub digest: [u8; 32],
}
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn validate(c: &Claims) -> io::Result<()> {
    if c.id == [0; 16]
        || !valid_id(&c.product)
        || !valid_id(&c.subject)
        || c.expires <= c.issued
        || c.expires - c.issued > MAX_VALIDITY
        || ((c.mode == Mode::Offline) != (c.server == [0; 16]))
        || c.device == Some([0; 32])
    {
        return Err(invalid("Invalid license claims"));
    }
    Ok(())
}
fn encode(c: &Claims) -> io::Result<Vec<u8>> {
    validate(c)?;
    let mut b = if c.device.is_some() {
        BOUND_MAGIC.to_vec()
    } else {
        LIC_MAGIC.to_vec()
    };
    b.push(if c.mode == Mode::Offline { 0 } else { 1 });
    b.extend(c.id);
    b.extend(c.server);
    b.extend(c.issued.to_le_bytes());
    b.extend(c.expires.to_le_bytes());
    if let Some(device) = c.device {
        b.extend(device);
    }
    b.push(c.product.len() as u8);
    b.extend(c.product.as_bytes());
    b.push(c.subject.len() as u8);
    b.extend(c.subject.as_bytes());
    Ok(b)
}
fn parse(b: &[u8]) -> io::Result<Claims> {
    if b.len() < 61 {
        return Err(invalid("Invalid license format"));
    }
    let bound = if &b[..8] == BOUND_MAGIC {
        true
    } else if &b[..8] == LIC_MAGIC {
        false
    } else {
        return Err(invalid("Invalid license magic"));
    };
    if (bound && !(93..=BOUND_MAX - 64).contains(&b.len()))
        || (!bound && !(61..=LIC_MAX - 64).contains(&b.len()))
    {
        return Err(invalid("Invalid license format"));
    }
    let mode = match b[8] {
        0 => Mode::Offline,
        1 => Mode::Online,
        _ => return Err(invalid("Unsupported license mode")),
    };
    let device = if bound {
        Some(b[57..89].try_into().unwrap())
    } else {
        None
    };
    let mut i = if bound { 89 } else { 57 };
    fn read_id(b: &[u8], i: &mut usize) -> io::Result<String> {
        let len = *b.get(*i).ok_or_else(|| invalid("Truncated license"))? as usize;
        *i += 1;
        if !(1..=32).contains(&len) {
            return Err(invalid("Invalid license identifier length"));
        }
        let s = std::str::from_utf8(
            b.get(*i..*i + len)
                .ok_or_else(|| invalid("Truncated license"))?,
        )
        .map_err(|_| invalid("Invalid identifier encoding"))?;
        *i += len;
        Ok(s.to_owned())
    }
    let product = read_id(b, &mut i)?;
    let subject = read_id(b, &mut i)?;
    if i != b.len() {
        return Err(invalid("Trailing license bytes"));
    }
    let claims = Claims {
        id: b[9..25].try_into().unwrap(),
        server: b[25..41].try_into().unwrap(),
        issued: u64::from_le_bytes(b[41..49].try_into().unwrap()),
        expires: u64::from_le_bytes(b[49..57].try_into().unwrap()),
        product,
        subject,
        mode,
        device,
    };
    validate(&claims)?;
    Ok(claims)
}
pub struct Issue<'a> {
    pub product: &'a str,
    pub subject: &'a str,
    pub days: u32,
    pub server: Option<[u8; 16]>,
}
pub fn issue_license(
    key: &Path,
    out: &Path,
    password: &[u8],
    request: Issue<'_>,
) -> io::Result<Claims> {
    issue_with_device(key, out, password, request, None)
}
pub fn issue_bound_license(
    key: &Path,
    out: &Path,
    password: &[u8],
    request: Issue<'_>,
    device: &kryptolith_device::DevicePublic,
) -> io::Result<Claims> {
    issue_with_device(key, out, password, request, Some(device.id()))
}
fn issue_with_device(
    key: &Path,
    out: &Path,
    password: &[u8],
    request: Issue<'_>,
    device: Option<[u8; 32]>,
) -> io::Result<Claims> {
    let issued = now()?;
    if !(1..=366).contains(&request.days) {
        return Err(invalid("Validity must be 1–366 days"));
    }
    let c = Claims {
        id: crypto::random::<16>().map_err(crypt)?,
        server: request.server.unwrap_or([0; 16]),
        issued,
        expires: issued
            .checked_add(u64::from(request.days) * 86400)
            .ok_or_else(|| invalid("Time overflow"))?,
        product: request.product.to_owned(),
        subject: request.subject.to_owned(),
        device,
        mode: if request.server.is_some() {
            Mode::Online
        } else {
            Mode::Offline
        },
    };
    let mut bytes = encode(&c)?;
    let sig = load_signer(key, password)?.sign(&bytes).map_err(crypt)?;
    bytes.extend(sig);
    publish(out, &bytes)?;
    Ok(c)
}
/// Verifies signature/encoding/time only. For Online this is NOT authorization.
pub fn inspect_license(path: &Path, public: &Path, at: u64) -> io::Result<VerifiedLicense> {
    let bytes = bounded(path, BOUND_MAX)?;
    if bytes.len() < 125 {
        return Err(invalid("Truncated license"));
    }
    let end = bytes.len() - 64;
    let claims = parse(&bytes[..end])?;
    crypto::verify_signature(
        &read_public(public)?,
        &bytes[..end],
        bytes[end..].try_into().unwrap(),
    )
    .map_err(|_| invalid("License signature invalid"))?;
    if at < claims.issued || at >= claims.expires {
        return Err(invalid("License not currently valid"));
    }
    Ok(VerifiedLicense {
        claims,
        digest: fingerprint(&bytes),
    })
}
/// Complete offline validation with an explicit expected product and subject.
pub fn verify_offline_license(
    path: &Path,
    public: &Path,
    product: &str,
    subject: &str,
) -> io::Result<VerifiedLicense> {
    verify_claims(path, public, product, subject, Mode::Offline)
}

/// Checks signed claims only; Online mode additionally requires ManagedClient authorization.
pub fn verify_claims(
    path: &Path,
    public: &Path,
    product: &str,
    subject: &str,
    mode: Mode,
) -> io::Result<VerifiedLicense> {
    let v = inspect_license(path, public, now()?)?;
    if v.claims.device.is_some()
        || v.claims.product != product
        || v.claims.subject != subject
        || v.claims.mode != mode
    {
        return Err(invalid("License product, subject or mode mismatch"));
    }
    Ok(v)
}

/// Only validates signed fields for a bound license. Caller must perform the device proof.
pub fn inspect_bound_claims(
    path: &Path,
    public: &Path,
    product: &str,
    subject: &str,
    mode: Mode,
    device: &kryptolith_device::DevicePublic,
) -> io::Result<VerifiedLicense> {
    let v = inspect_license(path, public, now()?)?;
    if v.claims.device != Some(device.id())
        || v.claims.product != product
        || v.claims.subject != subject
        || v.claims.mode != mode
    {
        return Err(invalid(
            "Bound license product, subject, mode or device mismatch",
        ));
    }
    Ok(v)
}
pub fn verify_bound_offline(
    path: &Path,
    public: &Path,
    product: &str,
    subject: &str,
    signer: &dyn kryptolith_device::DeviceSigner,
) -> io::Result<VerifiedLicense> {
    let v = inspect_bound_claims(
        path,
        public,
        product,
        subject,
        Mode::Offline,
        signer.public(),
    )?;
    let t = kryptolith_device::ProofTranscript {
        online: false,
        server: [0; 16],
        license: v.claims.id,
        digest: v.digest,
        device: signer.public().id(),
        nonce: crypto::random::<32>().map_err(crypt)?,
    };
    let proof = signer.sign_proof(&t)?;
    signer.public().verify(&t.encode(), &proof)?;
    if now()? >= v.claims.expires {
        return Err(invalid("License expired during verification"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWORD: &[u8] = b"public test password not a secret";
    #[test]
    fn encrypted_key_and_detached_manifest() {
        let d = tempfile::tempdir().unwrap();
        let p = |name: &str| d.path().join(name);
        let key = p("issuer.kkey");
        let public = p("issuer.kpub");
        let data = p("test.exe");
        let sig = p("test.ksig");
        generate_key(&key, PASSWORD).unwrap();
        let key_bytes = std::fs::read(&key).unwrap();
        assert_eq!(key_bytes.len(), KEY_LEN);
        assert!(generate_key(&key, PASSWORD).is_err());
        assert_eq!(std::fs::read(&key).unwrap(), key_bytes);
        assert!(export_public(&key, &public, b"wrong password").is_err());
        assert!(!public.exists());
        export_public(&key, &public, PASSWORD).unwrap();
        std::fs::write(&data, vec![42u8; 300_000]).unwrap();
        assert_eq!(sign_file(&data, &key, &sig, PASSWORD).unwrap(), 300_000);
        assert_eq!(verify_file(&data, &sig, &public).unwrap(), 300_000);
        let sig_bytes = std::fs::read(&sig).unwrap();
        assert!(sign_file(&data, &key, &sig, PASSWORD).is_err());
        assert_eq!(std::fs::read(&sig).unwrap(), sig_bytes);
        let modified = p("modified.exe");
        std::fs::write(&modified, vec![43u8; 300_000]).unwrap();
        assert!(verify_file(&modified, &sig, &public).is_err());
        let bad = p("bad.ksig");
        let mut corrupt = sig_bytes.clone();
        corrupt[48] ^= 1;
        std::fs::write(&bad, corrupt).unwrap();
        assert!(verify_file(&data, &bad, &public).is_err());
        let other = p("other.kpub");
        let secret = crypto::Key::generate().unwrap();
        let mut bytes = PUB_MAGIC.to_vec();
        bytes.extend(crypto::SigningKey::from_seed(&secret).unwrap().public_key());
        std::fs::write(&other, bytes).unwrap();
        assert!(verify_file(&data, &sig, &other).is_err());
        let mut bad_key = key_bytes;
        bad_key[50] ^= 1;
        std::fs::write(p("bad.kkey"), bad_key).unwrap();
        assert!(export_public(&p("bad.kkey"), &p("bad-out"), PASSWORD).is_err());
        std::fs::write(p("empty"), []).unwrap();
        sign_file(&p("empty"), &key, &p("empty.ksig"), PASSWORD).unwrap();
        assert_eq!(
            verify_file(&p("empty"), &p("empty.ksig"), &public).unwrap(),
            0
        );
    }
    #[test]
    fn license_claims_strict_modes_and_expiry() {
        let d = tempfile::tempdir().unwrap();
        let p = |name: &str| d.path().join(name);
        let key = p("issuer.kkey");
        let public = p("issuer.kpub");
        let offline = p("offline.klic");
        let online = p("online.klic");
        generate_key(&key, PASSWORD).unwrap();
        export_public(&key, &public, PASSWORD).unwrap();
        let c = issue_license(
            &key,
            &offline,
            PASSWORD,
            Issue {
                product: "example",
                subject: "alice",
                days: 7,
                server: None,
            },
        )
        .unwrap();
        assert_eq!(
            inspect_license(&offline, &public, c.issued)
                .unwrap()
                .claims
                .id,
            c.id
        );
        assert!(inspect_license(&offline, &public, c.issued - 1).is_err());
        assert!(inspect_license(&offline, &public, c.expires - 1).is_ok());
        assert!(inspect_license(&offline, &public, c.expires).is_err());
        assert!(verify_claims(&offline, &public, "other", "alice", Mode::Offline).is_err());
        assert!(verify_claims(&offline, &public, "example", "bob", Mode::Offline).is_err());
        assert!(verify_claims(&offline, &public, "example", "alice", Mode::Online).is_err());
        let product = "a".repeat(32);
        let subject = "b".repeat(32);
        let online_claims = issue_license(
            &key,
            &online,
            PASSWORD,
            Issue {
                product: &product,
                subject: &subject,
                days: 1,
                server: Some([9; 16]),
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&online).unwrap().len(), LIC_MAX);
        assert_eq!(
            verify_claims(&online, &public, &product, &subject, Mode::Online)
                .unwrap()
                .claims
                .server,
            [9; 16]
        );
        assert!(verify_claims(&online, &public, &product, &subject, Mode::Offline).is_err());
        assert!(issue_license(
            &key,
            &p("bad"),
            PASSWORD,
            Issue {
                product: "example",
                subject: "alice",
                days: 1,
                server: Some([0; 16])
            }
        )
        .is_err());
        assert!(issue_license(
            &key,
            &p("bad"),
            PASSWORD,
            Issue {
                product: "example",
                subject: "alice",
                days: 367,
                server: None
            }
        )
        .is_err());
        let bytes = std::fs::read(&offline).unwrap();
        for n in 0..bytes.len() {
            std::fs::write(p("bad"), &bytes[..n]).unwrap();
            assert!(inspect_license(&p("bad"), &public, c.issued).is_err());
        }
        let mut altered = bytes.clone();
        altered[9] ^= 1;
        std::fs::write(p("bad"), altered).unwrap();
        assert!(inspect_license(&p("bad"), &public, c.issued).is_err());
        let mut extended = bytes;
        extended.push(0);
        std::fs::write(p("bad"), extended).unwrap();
        assert!(inspect_license(&p("bad"), &public, c.issued).is_err());
        assert_ne!(online_claims.id, c.id);
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;
    use kryptolith_device::{DeviceSigner, SoftwareDevice};
    #[test]
    fn bound_offline_no_downgrade_wrong_device_and_tamper() {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n);
        let pass = b"public test password 123";
        generate_key(&p("issuer"), pass).unwrap();
        export_public(&p("issuer"), &p("pub"), pass).unwrap();
        kryptolith_device::generate_software(&p("device"), pass).unwrap();
        kryptolith_device::generate_software(&p("other"), pass).unwrap();
        let signer = SoftwareDevice::open(&p("device"), pass).unwrap();
        let other = SoftwareDevice::open(&p("other"), pass).unwrap();
        let c = issue_bound_license(
            &p("issuer"),
            &p("bound"),
            pass,
            Issue {
                product: "demo",
                subject: "alice",
                days: 2,
                server: None,
            },
            signer.public(),
        )
        .unwrap();
        assert_eq!(c.device, Some(signer.public().id()));
        assert!(verify_bound_offline(&p("bound"), &p("pub"), "demo", "alice", &signer).is_ok());
        assert!(verify_bound_offline(&p("bound"), &p("pub"), "demo", "alice", &other).is_err());
        assert!(verify_offline_license(&p("bound"), &p("pub"), "demo", "alice").is_err());
        let mut b = std::fs::read(p("bound")).unwrap();
        b[57] ^= 1;
        std::fs::write(p("bad"), b).unwrap();
        assert!(verify_bound_offline(&p("bad"), &p("pub"), "demo", "alice", &signer).is_err());
        issue_license(
            &p("issuer"),
            &p("unbound"),
            pass,
            Issue {
                product: "demo",
                subject: "alice",
                days: 2,
                server: None,
            },
        )
        .unwrap();
        assert!(verify_bound_offline(&p("unbound"), &p("pub"), "demo", "alice", &signer).is_err());
    }
}

#[cfg(test)]
mod rc1_tests;
