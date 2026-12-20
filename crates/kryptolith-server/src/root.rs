//! Local root-source selection and binding. All other KMS code still uses the
//! unwrapped secret in memory. Protected DB verifier deliberately rejects old binaries.
use super::*;
use kryptolith_hwroot::{Binding, Kind, RootProtector};
use rusqlite::TransactionBehavior;

pub enum RootSource<'a> {
    Software(&'a Path),
    Hardware {
        envelope: &'a Path,
        protector: &'a dyn RootProtector,
    },
}
impl RootSource<'_> {
    pub fn path(&self) -> &Path {
        match self {
            Self::Software(p) => p,
            Self::Hardware { envelope, .. } => envelope,
        }
    }
    pub fn binding(&self) -> Option<Binding> {
        match self {
            Self::Software(_) => None,
            Self::Hardware { protector, .. } => Some(protector.binding()),
        }
    }
    pub(crate) fn load(&self) -> LocalResult<crypto::Key> {
        match self {
            Self::Software(path) => read_key(path),
            Self::Hardware {
                envelope,
                protector,
            } => kryptolith_hwroot::unlock(envelope, *protector),
        }
    }
    pub(crate) fn store(&self, key: &crypto::Key) -> LocalResult<()> {
        match self {
            Self::Software(path) => {
                let mut f = create_private(path)?;
                f.write_all(key.secret_bytes())?;
                f.sync_all()?;
            }
            Self::Hardware {
                envelope,
                protector,
            } => {
                kryptolith_hwroot::protect(key, *protector, envelope)?;
            }
        }
        Ok(())
    }
}
pub(crate) struct Metadata {
    pub server: [u8; 16],
    pub binding: Option<Binding>,
    pub legacy: bool,
}
fn protected_verifier(root: &crypto::Key, binding: Binding) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Kryptolith bound vault root verifier v1\0");
    h.update([binding.kind.code()]);
    h.update(binding.fingerprint);
    h.update(root.secret_bytes());
    h.finalize().into()
}
fn policy(conn: &Connection) -> LocalResult<Option<Binding>> {
    let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='vault_root_policy' AND type='table')",[],|r|r.get(0))?;
    if !exists {
        return Ok(None);
    }
    let (kind, fp): (i64, Vec<u8>) = conn.query_row(
        "SELECT provider,fingerprint FROM vault_root_policy WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let count: i64 = conn.query_row("SELECT count(*) FROM vault_root_policy", [], |r| r.get(0))?;
    if count != 1 {
        return Err("Invalid root binding table".into());
    }
    Ok(Some(
        Binding {
            kind: Kind::from_code(u8::try_from(kind)?)?,
            fingerprint: fp.try_into().map_err(|_| "Invalid protector ID")?,
        }
        .validate()?,
    ))
}
pub(crate) fn metadata(conn: &Connection, root: &crypto::Key) -> LocalResult<Metadata> {
    let (id, verifier): (Vec<u8>, Vec<u8>) = conn.query_row(
        "SELECT server_id,key_id FROM vault WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let server = id.try_into().map_err(|_| "Invalid server ID")?;
    let binding = policy(conn)?;
    let legacy = binding.is_none() && verifier.as_slice() == key_id(root);
    let valid = match binding {
        Some(b) => verifier.as_slice() == protected_verifier(root, b),
        None => legacy || verifier.as_slice() == kms::root_id(root),
    };
    if !valid {
        return Err("Vault root or hardware binding mismatch".into());
    }
    Ok(Metadata {
        server,
        binding,
        legacy,
    })
}
pub(crate) fn check_source(meta: &Metadata, source: Option<Binding>) -> LocalResult<()> {
    if meta.binding != source {
        return Err("Explicit root source does not match stored vault policy; no fallback".into());
    }
    Ok(())
}
pub(crate) fn bind(
    conn: &Connection,
    root: &crypto::Key,
    meta: &Metadata,
    binding: Binding,
    operation: &str,
) -> LocalResult<()> {
    binding.validate()?;
    if meta.legacy {
        return Err("Upgrade legacy vault before hardware binding".into());
    }
    conn.execute_batch("CREATE TABLE IF NOT EXISTS vault_root_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1),provider INTEGER NOT NULL CHECK(provider IN(1,2)),fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32));")?;
    conn.execute("INSERT INTO vault_root_policy VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET provider=excluded.provider,fingerprint=excluded.fingerprint",params![binding.kind.code(),&binding.fingerprint[..]])?;
    if conn.execute(
        "UPDATE vault SET key_id=?1 WHERE singleton=1",
        [&protected_verifier(root, binding)[..]],
    )? != 1
    {
        return Err("Vault metadata disappeared".into());
    }
    kms::append_event(
        conn,
        root,
        &meta.server,
        "local-admin",
        operation,
        &format!(
            "{}:{}",
            binding.kind.as_str(),
            hex::encode(binding.fingerprint)
        ),
    )?;
    Ok(())
}
/// Offline conversion. Caller stops all server instances and verifies backup first.
/// The old raw key file is never deleted. The DB policy rejects it after commit.
pub fn protect_existing(
    db: &Path,
    raw: &Path,
    envelope: &Path,
    protector: &dyn RootProtector,
) -> LocalResult<Binding> {
    let root = read_key(raw)?;
    let mut conn = open_db(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_db_integrity(&tx)?;
    let meta = metadata(&tx, &root)?;
    check_source(&meta, None)?;
    if meta.legacy {
        return Err("Upgrade legacy vault before hardware protection".into());
    }
    kms::validate_keys(&tx, &root, &meta.server, false)?;
    let binding = kryptolith_hwroot::protect(&root, protector, envelope)?;
    bind(&tx, &root, &meta, binding, "root-protect")?;
    tx.commit()?;
    Ok(binding)
}
