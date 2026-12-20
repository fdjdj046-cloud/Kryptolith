#![forbid(unsafe_code)]
//! Local, explicit release verification and staging. No downloads, installation,
//! self-modification, executable launch, or changes to the running application.
use kryptolith_crypto as crypto;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const KEY_MAGIC: &[u8; 8] = b"KLTUPK01";
const PUB_MAGIC: &[u8; 8] = b"KLTUPP01";
const SIG_MAGIC: &[u8; 8] = b"KLTUPS01";
const DOMAIN: &[u8] = b"Kryptolith release manifest v1\0";
const MAX_MANIFEST: usize = 65536;
const MAX_FILES: usize = 128;
const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 2 * MAX_FILE;
const MAX_VALIDITY: u64 = 90 * 86400;
pub const MAX_RESPONSE: usize = 64 * 1024;
const THRESHOLD: usize = 2;
fn fail(s: &str) -> Box<dyn std::error::Error> {
    io::Error::other(s.to_owned()).into()
}
fn regular(p: &Path) -> Result<File> {
    if !fs::symlink_metadata(p)?.is_file() {
        return Err(fail("Expected regular file (no symlink)"));
    }
    let f = File::open(p)?;
    if !f.metadata()?.is_file() {
        return Err(fail("Expected regular file"));
    }
    Ok(f)
}
fn directory(p: &Path) -> Result<()> {
    if !fs::symlink_metadata(p)?.is_dir() {
        return Err(fail("Expected directory (no symlink)"));
    }
    Ok(())
}
fn bounded(p: &Path, n: usize) -> Result<Vec<u8>> {
    let f = regular(p)?;
    if f.metadata()?.len() > n as u64 {
        return Err(fail("Metadata too large"));
    }
    let mut b = Vec::new();
    f.take(n as u64 + 1).read_to_end(&mut b)?;
    if b.len() > n {
        return Err(fail("Metadata too large"));
    }
    Ok(b)
}
fn publish(p: &Path, b: &[u8]) -> Result<()> {
    let name = p.file_name().ok_or_else(|| fail("Invalid destination"))?;
    let parent = p
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let mut temp = NamedTempFile::new_in(&parent)?;
    temp.write_all(b)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(parent.join(name))
        .map_err(|e| e.error)?;
    Ok(())
}
fn new_file(p: &Path) -> Result<File> {
    let mut opt = OpenOptions::new();
    opt.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    Ok(opt.open(p)?)
}
fn new_dir(p: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)?;
    Ok(())
}
fn sync_mkdir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(p)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}
fn clock() -> Result<u64> {
    Ok(kryptolith_integrity::now()?)
}
fn password_check(p: &[u8]) -> Result<()> {
    if std::str::from_utf8(p)?.chars().count() < 12 || p.len() > 1024 {
        return Err(fail(
            "Use a strong release-key password (12+ characters, max 1024 bytes)",
        ));
    }
    Ok(())
}
pub fn keygen(p: &Path, password: &[u8]) -> Result<()> {
    password_check(password)?;
    let seed = crypto::Key::generate()?;
    let salt = crypto::random::<16>()?;
    let nonce = crypto::random::<24>()?;
    let key = crypto::Key::derive(password, &salt)?;
    let mut b = KEY_MAGIC.to_vec();
    b.extend(salt);
    b.extend(nonce);
    b.extend(crypto::wrap(&seed, &key, &nonce, &b)?);
    publish(p, &b)
}
fn signer(p: &Path, password: &[u8]) -> Result<crypto::SigningKey> {
    password_check(password)?;
    let b = bounded(p, 96)?;
    if b.len() != 96 || &b[..8] != KEY_MAGIC {
        return Err(fail("Not an encrypted release signer"));
    }
    let key = crypto::Key::derive(password, b[8..24].try_into()?)?;
    let seed = crypto::unwrap(b[48..].try_into()?, &key, b[24..48].try_into()?, &b[..48])?;
    Ok(crypto::SigningKey::from_seed(&seed)?)
}
pub fn export_public(p: &Path, out: &Path, password: &[u8]) -> Result<String> {
    let pk = signer(p, password)?.public_key();
    let mut b = PUB_MAGIC.to_vec();
    b.extend(pk);
    publish(out, &b)?;
    Ok(fingerprint(&pk))
}
fn public(p: &Path) -> Result<[u8; 32]> {
    let b = bounded(p, 40)?;
    if b.len() != 40 || &b[..8] != PUB_MAGIC {
        return Err(fail("Not a Kryptolith release public key"));
    }
    let pk: [u8; 32] = b[8..].try_into()?;
    if pk == [0; 32] {
        return Err(fail("Invalid release public key"));
    }
    Ok(pk)
}
pub fn public_fingerprint(path: &Path) -> Result<String> {
    Ok(fingerprint(&public(path)?))
}
fn fingerprint(pk: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(pk))
}

/// Fixed numeric triplet. No pre-release/build strings. Canonical decimal form.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Version(pub u32, pub u32, pub u32);
impl Version {
    pub fn parse(s: &str) -> Result<Self> {
        let fields: Vec<_> = s.split('.').collect();
        if fields.len() != 3 {
            return Err(fail("Version must be major.minor.patch"));
        }
        let mut a = [0u32; 3];
        for (i, p) in fields.iter().enumerate() {
            if p.is_empty()
                || p.len() > 9
                || !p.bytes().all(|b| b.is_ascii_digit())
                || p.len() > 1 && p.starts_with('0')
            {
                return Err(fail("Non-canonical version"));
            }
            a[i] = p.parse()?;
        }
        Ok(Self(a[0], a[1], a[2]))
    }
}
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}
pub fn target_for(role: &str) -> Result<String> {
    let t = format!("{role}-{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    target(&t)?;
    Ok(t)
}
fn target(s: &str) -> Result<()> {
    let p: Vec<_> = s.split('-').collect();
    if p.len() != 3
        || !matches!(p[0], "client" | "server")
        || !matches!(p[1], "windows" | "linux")
        || !matches!(p[2], "x86_64" | "aarch64")
    {
        return Err(fail(
            "Invalid target: client/server-windows/linux-x86_64/aarch64",
        ));
    }
    Ok(())
}
fn local_target(s: &str) -> Result<()> {
    target(s)?;
    if target_for(s.split('-').next().unwrap())? != s {
        return Err(fail("Target is not this host platform"));
    }
    Ok(())
}
fn valid_name(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 96
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || s.ends_with('.')
        || !s.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
    {
        return false;
    }
    let stem = s.split('.').next().unwrap();
    !matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}
fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub product: String,
    pub target: String,
    pub version: String,
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub files: Vec<Entry>,
}
fn validate(m: &Manifest) -> Result<u64> {
    target(&m.target)?;
    Version::parse(&m.version)?;
    if m.schema != 1
        || m.product != "kryptolith"
        || m.sequence == 0
        || m.sequence > i64::MAX as u64
        || m.issued == 0
        || m.expires <= m.issued
        || m.expires - m.issued > MAX_VALIDITY
        || m.files.is_empty()
        || m.files.len() > MAX_FILES
    {
        return Err(fail("Invalid manifest fields or bounds"));
    }
    let mut previous = "";
    let mut total = 0u64;
    for e in &m.files {
        if !valid_name(&e.name)
            || e.name.as_str() <= previous
            || e.bytes > MAX_FILE
            || !digest_ok(&e.sha256)
        {
            return Err(fail("Invalid, duplicated or unordered file entry"));
        }
        previous = &e.name;
        total = total
            .checked_add(e.bytes)
            .ok_or_else(|| fail("File size overflow"))?;
        if total > MAX_TOTAL {
            return Err(fail("Total package limit exceeded"));
        }
    }
    Ok(total)
}
fn fresh(m: &Manifest, at: u64) -> Result<()> {
    if m.issued > at || m.expires <= at {
        return Err(fail("Manifest not yet valid or expired"));
    }
    Ok(())
}
fn encode(m: &Manifest) -> Result<Vec<u8>> {
    validate(m)?;
    let b = serde_json::to_vec(m)?;
    if b.len() > MAX_MANIFEST {
        return Err(fail("Manifest too large"));
    }
    Ok(b)
}
fn load_manifest(p: &Path) -> Result<(Manifest, Vec<u8>)> {
    let b = bounded(p, MAX_MANIFEST)?;
    let m = decode_manifest(&b)?;
    Ok((m, b))
}
fn decode_manifest(b: &[u8]) -> Result<Manifest> {
    if b.len() > MAX_MANIFEST {
        return Err(fail("Manifest too large"));
    }
    let m: Manifest = serde_json::from_slice(b)?;
    if encode(&m)? != b {
        return Err(fail("Manifest is not canonical JSON"));
    }
    Ok(m)
}
fn message(b: &[u8]) -> Vec<u8> {
    let mut v = DOMAIN.to_vec();
    v.extend(b);
    v
}
fn filenames(dir: &Path) -> Result<Vec<String>> {
    directory(dir)?;
    let mut names = Vec::new();
    for file in fs::read_dir(dir)? {
        let file = file?;
        if names.len() >= MAX_FILES || !file.file_type()?.is_file() {
            return Err(fail(
                "Bundle must contain only regular flat files, within limit",
            ));
        }
        let name = file
            .file_name()
            .into_string()
            .map_err(|_| fail("Non-UTF8 file name"))?;
        if !valid_name(&name) {
            return Err(fail("Unsafe or non-canonical file name"));
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}
fn hash_copy(
    path: &Path,
    expected: Option<u64>,
    mut dest: Option<&mut File>,
) -> Result<(u64, String)> {
    let mut f = regular(path)?;
    let before = f.metadata()?;
    let limit = expected.unwrap_or(MAX_FILE);
    if before.len() > limit || expected.is_some_and(|n| n != before.len()) {
        return Err(fail("Payload size mismatch or too large"));
    }
    let mut h = Sha256::new();
    let mut count = 0u64;
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .ok_or_else(|| fail("File length overflow"))?;
        if count > limit {
            return Err(fail("Payload grew beyond limit"));
        }
        h.update(&buf[..n]);
        if let Some(out) = dest.as_deref_mut() {
            out.write_all(&buf[..n])?
        }
    }
    let after = f.metadata()?;
    if count != before.len()
        || count != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(fail("Payload changed while reading"));
    }
    Ok((count, hex::encode(h.finalize())))
}
fn check_payload(m: &Manifest, dir: &Path, out: Option<&Path>) -> Result<()> {
    let names = filenames(dir)?;
    if names
        .iter()
        .map(String::as_str)
        .ne(m.files.iter().map(|e| e.name.as_str()))
    {
        return Err(fail("Payload file set does not equal signed manifest"));
    }
    for e in &m.files {
        let mut f = match out {
            Some(p) => Some(new_file(&p.join(&e.name))?),
            None => None,
        };
        let (size, digest) = hash_copy(&dir.join(&e.name), Some(e.bytes), f.as_mut())?;
        if size != e.bytes || digest != e.sha256 {
            return Err(fail("Payload hash mismatch"));
        }
        if let Some(f) = f {
            f.sync_all()?
        }
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    dir: &Path,
    out: &Path,
    target_name: &str,
    version: &str,
    sequence: u64,
    issued: u64,
    expires: u64,
) -> Result<Manifest> {
    let names = filenames(dir)?;
    let mut files = Vec::new();
    let mut total = 0u64;
    for name in names {
        let size = regular(&dir.join(&name))?.metadata()?.len();
        total = total
            .checked_add(size)
            .ok_or_else(|| fail("Size overflow"))?;
        if total > MAX_TOTAL || size > MAX_FILE {
            return Err(fail("Bundle too large"));
        }
        let (bytes, sha256) = hash_copy(&dir.join(&name), Some(size), None)?;
        files.push(Entry {
            name,
            bytes,
            sha256,
        });
    }
    let m = Manifest {
        schema: 1,
        product: "kryptolith".into(),
        target: target_name.into(),
        version: version.into(),
        sequence,
        issued,
        expires,
        files,
    };
    publish(out, &encode(&m)?)?;
    Ok(m)
}
pub fn sign(
    manifest: &Path,
    dir: &Path,
    key: &Path,
    out: &Path,
    password: &[u8],
) -> Result<String> {
    let (m, b) = load_manifest(manifest)?;
    fresh(&m, clock()?)?;
    check_payload(&m, dir, None)?;
    let signer = signer(key, password)?;
    let pk = signer.public_key();
    let sig = signer.sign(&message(&b))?;
    let mut v = SIG_MAGIC.to_vec();
    v.extend(pk);
    v.extend(sig);
    publish(out, &v)?;
    Ok(fingerprint(&pk))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub target: String,
    pub version: String,
    pub sequence: u64,
    pub last_accepted_utc: u64,
    pub manifest_sha256: Option<String>,
    pub threshold: usize,
    pub trusted_keys: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub target: String,
    pub version: String,
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub files: Vec<Entry>,
    pub total_bytes: u64,
    pub valid_signatures: usize,
    pub manifest_sha256: String,
    pub action: String,
}
struct Trust {
    status: Status,
    keys: [[u8; 32]; 3],
}
fn connect(path: &Path) -> Result<Connection> {
    regular(path)?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    Ok(conn)
}
pub fn init(
    path: &Path,
    target_name: &str,
    version: &str,
    sequence: u64,
    keys: &[PathBuf],
) -> Result<Status> {
    local_target(target_name)?;
    Version::parse(version)?;
    if sequence > i64::MAX as u64 || keys.len() != 3 {
        return Err(fail("Exactly three trust keys and valid sequence required"));
    }
    let mut ks = Vec::new();
    for k in keys {
        ks.push(public(k)?)
    }
    ks.sort();
    ks.dedup();
    if ks.len() != 3 {
        return Err(fail("Require three distinct public keys"));
    }
    drop(new_file(path)?);
    let mut con = connect(path)?;
    let tx = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), target TEXT NOT NULL, version TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence>=0), accepted INTEGER NOT NULL CHECK(accepted>=0), digest TEXT, k1 BLOB NOT NULL CHECK(length(k1)=32), k2 BLOB NOT NULL CHECK(length(k2)=32), k3 BLOB NOT NULL CHECK(length(k3)=32));")?;
    tx.execute(
        "INSERT INTO state VALUES(1,?1,?2,?3,0,NULL,?4,?5,?6)",
        params![
            target_name,
            version,
            sequence as i64,
            &ks[0][..],
            &ks[1][..],
            &ks[2][..]
        ],
    )?;
    tx.commit()?;
    Ok(read_trust(&con)?.status)
}
fn read_trust(con: &Connection) -> Result<Trust> {
    let (target_name, version, seq, accepted, digest, k1, k2, k3): (
        String,
        String,
        i64,
        i64,
        Option<String>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    ) = con.query_row(
        "SELECT target,version,sequence,accepted,digest,k1,k2,k3 FROM state WHERE singleton=1",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )?;
    local_target(&target_name)?;
    Version::parse(&version)?;
    let keys: [[u8; 32]; 3] = [
        k1.try_into().map_err(|_| fail("Invalid key state"))?,
        k2.try_into().map_err(|_| fail("Invalid key state"))?,
        k3.try_into().map_err(|_| fail("Invalid key state"))?,
    ];
    if keys[0] == [0; 32]
        || keys[0] >= keys[1]
        || keys[1] >= keys[2]
        || seq < 0
        || accepted < 0
        || digest.as_ref().is_some_and(|d| !digest_ok(d))
        || (digest.is_none() != (accepted == 0))
    {
        return Err(fail("Invalid trust state"));
    }
    let status = Status {
        target: target_name,
        version,
        sequence: seq as u64,
        last_accepted_utc: accepted as u64,
        manifest_sha256: digest,
        threshold: THRESHOLD,
        trusted_keys: keys.iter().map(fingerprint).collect(),
    };
    Ok(Trust { status, keys })
}
pub fn status(path: &Path) -> Result<Status> {
    Ok(read_trust(&connect(path)?)?.status)
}
fn verify_sigs(trust: &Trust, b: &[u8], sig_paths: &[PathBuf]) -> Result<Vec<([u8; 32], Vec<u8>)>> {
    if !(THRESHOLD..=3).contains(&sig_paths.len()) {
        return Err(fail("Require 2 or 3 distinct trusted signatures"));
    }
    let msg = message(b);
    let mut accepted = Vec::new();
    for p in sig_paths {
        let sig = bounded(p, 104)?;
        if sig.len() != 104 || &sig[..8] != SIG_MAGIC {
            return Err(fail("Invalid release signature format"));
        }
        let pk: [u8; 32] = sig[8..40].try_into()?;
        if !trust.keys.contains(&pk) || accepted.iter().any(|(k, _)| *k == pk) {
            return Err(fail("Unknown or duplicate release signer"));
        }
        crypto::verify_signature(&pk, &msg, sig[40..].try_into()?)
            .map_err(|_| fail("Release signature invalid"))?;
        accepted.push((pk, sig));
    }
    Ok(accepted)
}
fn report(m: &Manifest, b: &[u8], count: usize, action: &str) -> Result<Report> {
    Ok(Report {
        target: m.target.clone(),
        version: m.version.clone(),
        sequence: m.sequence,
        issued: m.issued,
        expires: m.expires,
        files: m.files.clone(),
        total_bytes: validate(m)?,
        valid_signatures: count,
        manifest_sha256: hex::encode(Sha256::digest(b)),
        action: action.into(),
    })
}
fn newer(trust: &Trust, m: &Manifest, at: u64) -> Result<()> {
    if trust.status.target != m.target {
        return Err(fail("Wrong release target"));
    }
    if at < trust.status.last_accepted_utc {
        return Err(fail("Local clock moved behind last acceptance"));
    }
    fresh(m, at)?;
    if m.sequence <= trust.status.sequence
        || Version::parse(&m.version)? <= Version::parse(&trust.status.version)?
    {
        return Err(fail("Release rollback or replay rejected"));
    }
    Ok(())
}
pub fn check(state: &Path, manifest: &Path, dir: &Path, sigs: &[PathBuf]) -> Result<Report> {
    let con = connect(state)?;
    let trust = read_trust(&con)?;
    let (m, b) = load_manifest(manifest)?;
    newer(&trust, &m, clock()?)?;
    let accepted = verify_sigs(&trust, &b, sigs)?;
    check_payload(&m, dir, None)?;
    newer(&trust, &m, clock()?)?;
    report(&m, &b, accepted.len(), "verified")
}
/// Explicit staging only. Locks state during check+copy. Source files are never
/// modified. A failure after mkdir may leave an unaccepted directory; never run it.
/// Database is committed only after all content and evidence have been synced.
pub fn stage(
    state: &Path,
    manifest: &Path,
    dir: &Path,
    sigs: &[PathBuf],
    dest: &Path,
) -> Result<Report> {
    let mut con = connect(state)?;
    let tx = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let trust = read_trust(&tx)?;
    let (m, b) = load_manifest(manifest)?;
    newer(&trust, &m, clock()?)?;
    let accepted = verify_sigs(&trust, &b, sigs)?;
    // Reject bad inputs before mkdir; copy+hash again below to verify actual output.
    check_payload(&m, dir, None)?;
    new_dir(dest)?;
    let payload = dest.join("payload");
    new_dir(&payload)?;
    check_payload(&m, dir, Some(&payload))?;
    check_payload(&m, &payload, None)?;
    publish(&dest.join("release.kmanifest"), &b)?;
    for (pk, sig) in &accepted {
        publish(&dest.join(format!("{}.krsig", fingerprint(pk))), sig)?;
    }
    sync_mkdir(&payload)?;
    sync_mkdir(dest)?;
    sync_mkdir(
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let at = clock()?;
    newer(&trust, &m, at)?;
    let r = report(&m, &b, accepted.len(), "staged")?;
    tx.execute(
        "UPDATE state SET version=?1,sequence=?2,accepted=?3,digest=?4 WHERE singleton=1",
        params![
            m.version,
            m.sequence as i64,
            i64::try_from(at)?,
            r.manifest_sha256
        ],
    )?;
    tx.commit()?;
    Ok(r)
}
/// Verifies a staged release against the exact currently accepted digest; no
/// freshness requirement for already accepted content, no authorization to run.
pub fn verify_staged(state: &Path, dir: &Path) -> Result<Report> {
    directory(dir)?;
    let trust = read_trust(&connect(state)?)?;
    let (m, b) = load_manifest(&dir.join("release.kmanifest"))?;
    let digest = hex::encode(Sha256::digest(&b));
    if trust.status.manifest_sha256.as_deref() != Some(&digest)
        || m.version != trust.status.version
        || m.sequence != trust.status.sequence
        || m.target != trust.status.target
    {
        return Err(fail("Not the currently accepted release"));
    }
    let mut sigs = Vec::new();
    let mut count = 0;
    for e in fs::read_dir(dir)? {
        let e = e?;
        count += 1;
        if count > 5 {
            return Err(fail("Unexpected staging metadata"));
        }
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| fail("Invalid staging name"))?;
        if name == "payload" || name == "release.kmanifest" {
            continue;
        }
        let stem = name
            .strip_suffix(".krsig")
            .ok_or_else(|| fail("Unexpected staged file"))?;
        if !digest_ok(stem) {
            return Err(fail("Invalid signature evidence name"));
        }
        let bytes = bounded(&e.path(), 104)?;
        if bytes.len() != 104 || fingerprint(&bytes[8..40].try_into()?) != stem {
            return Err(fail("Signature evidence name mismatch"));
        }
        sigs.push(e.path());
    }
    let accepted = verify_sigs(&trust, &b, &sigs)?;
    check_payload(&m, &dir.join("payload"), None)?;
    report(&m, &b, accepted.len(), "current-verified")
}

#[cfg(test)]
mod rc1_tests;
