//! Explicit encrypted snapshot/recovery. Root key never written into staging plaintext bundle.
//! Restore only to a newly created directory; never replace source or existing vault.
use super::*;
use kryptolith_kms::MAX_BACKUP_BYTES;
use rusqlite::{
    backup::{Backup, StepResult},
    MAIN_DB,
};
use std::time::{Duration, Instant};
const MAGIC: &[u8; 8] = b"KLTBKP01";
const HEADER_SIZE: usize = 56;
const CHUNK: usize = 1024 * 1024;
const OVERHEAD: usize = 17;
fn validate_snapshot(conn: &Connection, root: &crypto::Key) -> LocalResult<root::Metadata> {
    check_db_integrity(conn)?;
    let meta = root::metadata(conn, root)?;
    kms::validate_keys(conn, root, &meta.server, meta.legacy)?;
    Ok(meta)
}
fn size_check(conn: &Connection) -> LocalResult<()> {
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    if pages <= 0
        || page_size <= 0
        || pages.checked_mul(page_size).ok_or("SQLite size overflow")? > MAX_BACKUP_BYTES as i64
    {
        return Err("Snapshot exceeds experimental 64 MiB limit".into());
    }
    Ok(())
}
fn snapshot(db: &Path) -> LocalResult<Connection> {
    check_db_path(db)?;
    let src = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    src.busy_timeout(Duration::from_secs(3))?;
    // Pin a read transaction before checking size. No source modification.
    src.execute_batch("PRAGMA trusted_schema=OFF; BEGIN;")?;
    size_check(&src)?;
    let mut dst = Connection::open_in_memory()?;
    {
        let copy = Backup::new(&src, &mut dst)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match copy.step(128)? {
                StepResult::Done => break,
                StepResult::More => {}
                StepResult::Busy | StepResult::Locked => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => return Err("Unexpected SQLite backup state".into()),
            }
            if Instant::now() >= deadline {
                return Err("SQLite snapshot timed out".into());
            }
        }
    }
    src.execute_batch("COMMIT;")?;
    dst.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    size_check(&dst)?;
    Ok(dst)
}
fn password_check(password: &[u8]) -> LocalResult<()> {
    if std::str::from_utf8(password)?.chars().count() < 12 || password.len() > 1024 {
        return Err("Choose a backup password with at least 12 characters (max 1024 bytes)".into());
    }
    Ok(())
}
pub fn backup_vault(db: &Path, key_path: &Path, out: &Path, password: &[u8]) -> LocalResult<u64> {
    backup_vault_source(db, &RootSource::Software(key_path), out, password)
}
pub fn backup_vault_source(
    db: &Path,
    source: &RootSource<'_>,
    out: &Path,
    password: &[u8],
) -> LocalResult<u64> {
    password_check(password)?;
    if out.exists() {
        return Err("Backup destination already exists".into());
    }
    let root = source.load()?;
    let mut snap = snapshot(db)?;
    let meta = validate_snapshot(&snap, &root)?;
    root::check_source(&meta, source.binding())?;
    let data = snap.serialize(MAIN_DB)?;
    let len = u64::try_from(data.len())?;
    if len == 0 || len > MAX_BACKUP_BYTES {
        return Err("Invalid snapshot length".into());
    }
    let salt = crypto::random::<16>()?;
    let key = crypto::Key::derive(password, &salt)?;
    let (mut stream, sh) = crypto::EncryptStream::new(&key)?;
    let mut header = Vec::with_capacity(HEADER_SIZE);
    header.extend(MAGIC);
    header.extend(salt);
    header.extend(sh);
    header.extend(len.to_le_bytes());
    let filename = out.file_name().ok_or("Invalid backup file name")?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let mut tmp = tempfile::NamedTempFile::new_in(&parent)?;
    tmp.write_all(&header)?;
    tmp.write_all(&stream.push(root.secret_bytes(), &header, crypto::Tag::Message)?)?;
    for chunk in data.chunks(CHUNK) {
        tmp.write_all(&stream.push(chunk, &header, crypto::Tag::Message)?)?;
    }
    tmp.write_all(&stream.push(&[], &header, crypto::Tag::Final)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(parent.join(filename))
        .map_err(|e| e.error)?;
    Ok(len)
}
fn frame(
    stream: &mut crypto::DecryptStream,
    file: &mut fs::File,
    header: &[u8],
    len: usize,
    tag: crypto::Tag,
) -> LocalResult<Zeroizing<Vec<u8>>> {
    let mut ciphertext = vec![0u8; len + OVERHEAD];
    file.read_exact(&mut ciphertext)?;
    let (plain, actual) = stream.pull(&ciphertext, header)?;
    if plain.len() != len || actual != tag {
        return Err("Unexpected encrypted backup frame".into());
    }
    Ok(plain)
}
fn decode_backup(path: &Path, password: &[u8]) -> LocalResult<(crypto::Key, Zeroizing<Vec<u8>>)> {
    password_check(password)?;
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("Expected regular backup file".into());
    }
    let mut file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("Expected regular backup file".into());
    }
    let mut header = [0u8; HEADER_SIZE];
    file.read_exact(&mut header)?;
    if &header[..8] != MAGIC {
        return Err("Invalid backup magic".into());
    }
    let len = u64::from_le_bytes(header[48..56].try_into()?);
    if len == 0 || len > MAX_BACKUP_BYTES {
        return Err("Invalid backup size".into());
    }
    let expected = HEADER_SIZE as u64
        + 32
        + OVERHEAD as u64
        + len
        + len.div_ceil(CHUNK as u64) * OVERHEAD as u64
        + OVERHEAD as u64;
    if file.metadata()?.len() != expected {
        return Err("Encrypted backup length mismatch".into());
    }
    let key = crypto::Key::derive(password, header[8..24].try_into()?)?;
    let mut stream = crypto::DecryptStream::new(&key, header[24..48].try_into()?)?;
    let secret = frame(&mut stream, &mut file, &header, 32, crypto::Tag::Message)?;
    let mut root = Zeroizing::new([0u8; 32]);
    root.copy_from_slice(&secret);
    let root = crypto::Key::from_secret(root);
    let mut db = Zeroizing::new(Vec::with_capacity(len as usize));
    while db.len() < len as usize {
        let n = (len as usize - db.len()).min(CHUNK);
        let chunk = frame(&mut stream, &mut file, &header, n, crypto::Tag::Message)?;
        db.extend_from_slice(&chunk);
    }
    frame(&mut stream, &mut file, &header, 0, crypto::Tag::Final)?;
    if file.read(&mut [0u8; 1])? != 0 {
        return Err("Trailing encrypted backup data".into());
    }
    Ok((root, db))
}
/// Validates the complete AEAD stream, SQLite structure, root, every wrapped key
/// and KMS audit before touching the destination. Caller must keep this a test
/// recovery: restoring an old snapshot can restore old authorization/revocation state.
pub fn restore_vault(path: &Path, new_dir: &Path, password: &[u8]) -> LocalResult<u64> {
    restore_impl(path, new_dir, password, None)
}
pub fn restore_vault_hardware(
    path: &Path,
    new_dir: &Path,
    password: &[u8],
    protector: &dyn kryptolith_hwroot::RootProtector,
) -> LocalResult<u64> {
    restore_impl(path, new_dir, password, Some(protector))
}
fn restore_impl(
    path: &Path,
    new_dir: &Path,
    password: &[u8],
    protector: Option<&dyn kryptolith_hwroot::RootProtector>,
) -> LocalResult<u64> {
    if fs::symlink_metadata(new_dir).is_ok() {
        return Err("Restore requires a new directory".into());
    }
    let (root, db) = decode_backup(path, password)?;
    let mut conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    conn.deserialize_read_exact(MAIN_DB, db.as_slice(), db.len(), true)?;
    let meta = validate_snapshot(&conn, &root)?;
    // Software restore cannot silently downgrade an already protected snapshot.
    if protector.is_none() && meta.binding.is_some() {
        return Err(
            "Protected backup requires explicit hardware restore; software fallback forbidden"
                .into(),
        );
    }
    let mut writable = if let Some(provider) = protector {
        if meta.legacy {
            return Err("Restore legacy backup to software, migrate KMS, then protect".into());
        }
        let mut writable = Connection::open_in_memory()?;
        {
            let copy = Backup::new(&conn, &mut writable)?;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match copy.step(128)? {
                    StepResult::Done => break,
                    StepResult::More => {}
                    StepResult::Busy | StepResult::Locked => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    _ => return Err("Unexpected restore copy state".into()),
                }
                if Instant::now() >= deadline {
                    return Err("Restore copy timed out".into());
                }
            }
        }
        writable.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
        let tx = writable.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        root::bind(&tx, &root, &meta, provider.binding(), "root-recover")?;
        tx.commit()?;
        size_check(&writable)?;
        validate_snapshot(&writable, &root)?;
        Some(writable)
    } else {
        None
    };
    drop(conn);
    // New private destination only; disk failure may leave partial new output.
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(new_dir)?;
    if let Some(provider) = protector {
        // Never publish plaintext root for hardware recovery, even temporarily.
        kryptolith_hwroot::protect(&root, provider, &new_dir.join("vault.kroot"))?;
        let mut snapshot = writable
            .take()
            .ok_or("Missing writable recovery snapshot")?;
        let data = snapshot.serialize(MAIN_DB)?;
        let mut dst = create_private(&new_dir.join("vault.sqlite"))?;
        dst.write_all(&data)?;
        dst.sync_all()?;
        Ok(data.len() as u64)
    } else {
        let mut dst = create_private(&new_dir.join("vault.sqlite"))?;
        dst.write_all(&db)?;
        dst.sync_all()?;
        let mut key = create_private(&new_dir.join("vault.key"))?;
        key.write_all(root.secret_bytes())?;
        key.sync_all()?;
        Ok(db.len() as u64)
    }
}

/// Portable backup protected by a random password split between two custodians.
/// Outputs must be distinct and new; a partial set after failure is unusable.
pub fn backup_quorum(
    db: &Path,
    source: &RootSource<'_>,
    out: &Path,
    share1: &Path,
    share2: &Path,
) -> LocalResult<u64> {
    fn destination(p: &Path) -> LocalResult<std::path::PathBuf> {
        if fs::symlink_metadata(p).is_ok() {
            return Err("Choose new recovery output paths".into());
        }
        Ok(p.parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?
            .join(p.file_name().ok_or("Invalid path")?))
    }
    let a = destination(out)?;
    let b = destination(share1)?;
    let c = destination(share2)?;
    if a == b || a == c || b == c {
        return Err("Choose three distinct recovery output paths".into());
    }
    let pair = kryptolith_hwroot::RecoveryPair::generate()?;
    let len = backup_vault_source(db, source, out, pair.password())?;
    pair.write(share1, share2)?;
    Ok(len)
}
pub fn restore_quorum(
    path: &Path,
    new_dir: &Path,
    share1: &Path,
    share2: &Path,
    protector: Option<&dyn kryptolith_hwroot::RootProtector>,
) -> LocalResult<u64> {
    let pw = kryptolith_hwroot::recovery_password(share1, share2)?;
    restore_impl(path, new_dir, pw.as_bytes(), protector)
}
