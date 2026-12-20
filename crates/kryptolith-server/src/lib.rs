#![forbid(unsafe_code)]
//! Local-development managed key service. No plaintext file uploads, no deletion of DEKs.
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as RoutePath, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use kryptolith_crypto as crypto;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

type LocalResult<T> = Result<T, Box<dyn Error>>;
type Api<T> = Result<T, StatusCode>;
const LIMIT: i64 = 1000;
mod backup;
mod kms;
mod root;
pub use backup::{
    backup_quorum, backup_vault, backup_vault_source, restore_quorum, restore_vault,
    restore_vault_hardware,
};
pub use kms::upgrade;
pub use root::{protect_existing, RootSource};

pub struct Vault {
    conn: Mutex<Connection>,
    kek: crypto::Key,
    server_id: [u8; 16],
    binding: Option<kryptolith_hwroot::Binding>,
}

fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn key_id(key: &crypto::Key) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Kryptolith local vault key verifier v1\0");
    hash.update(key.secret_bytes());
    hash.finalize().into()
}
fn read_key(path: &Path) -> LocalResult<crypto::Key> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("Expected regular root file".into());
    }
    let mut file = fs::File::open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() != 32 {
        return Err("Invalid KEK file".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut key[..])?;
    if file.read(&mut [0u8; 1])? != 0 {
        return Err("Invalid root key length".into());
    }
    Ok(crypto::Key::from_secret(key))
}
fn check_db_path(path: &Path) -> LocalResult<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("Expected regular vault database (no symlink)".into());
    }
    Ok(())
}

fn check_db_integrity(conn: &Connection) -> LocalResult<()> {
    // Check structure and relations, not authenticity of every SQL row.
    // Called before any migration or recovery publication.
    let mut stmt = conn.prepare("PRAGMA quick_check")?;
    let mut rows = stmt.query([])?;
    let first = rows.next()?.ok_or("Missing integrity result")?;
    if first.get::<_, String>(0)? != "ok" || rows.next()?.is_some() {
        return Err("SQLite vault integrity check failed".into());
    }
    if conn.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("Vault foreign key check failed".into());
    }
    Ok(())
}

fn open_db(path: &Path) -> LocalResult<Connection> {
    check_db_path(path)?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;",
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    Ok(conn)
}

pub fn initialize(db: &Path, key_path: &Path) -> LocalResult<()> {
    initialize_source(db, &RootSource::Software(key_path))
}
pub fn initialize_source(db: &Path, source: &RootSource<'_>) -> LocalResult<()> {
    if fs::symlink_metadata(db).is_ok()
        || fs::symlink_metadata(source.path()).is_ok()
        || db == source.path()
    {
        return Err("Choose two new distinct paths".into());
    }
    let kek = crypto::Key::generate()?;
    source.store(&kek)?;
    drop(create_private(db)?);
    let mut conn = open_db(db)?;
    let tx = conn.transaction()?;
    tx.execute_batch("
        CREATE TABLE vault (singleton INTEGER PRIMARY KEY CHECK(singleton=1), server_id BLOB NOT NULL CHECK(length(server_id)=16), key_id BLOB NOT NULL CHECK(length(key_id)=32));
        CREATE TABLE users (subject TEXT PRIMARY KEY, token_hash BLOB UNIQUE NOT NULL CHECK(length(token_hash)=32));
        CREATE TABLE objects (id BLOB PRIMARY KEY CHECK(length(id)=16), owner TEXT NOT NULL REFERENCES users(subject), nonce BLOB NOT NULL CHECK(length(nonce)=24), wrapped BLOB NOT NULL CHECK(length(wrapped)=48), active INTEGER NOT NULL CHECK(active IN (0,1)));
        CREATE TABLE grants (id BLOB NOT NULL REFERENCES objects(id), subject TEXT NOT NULL REFERENCES users(subject), PRIMARY KEY(id,subject));
        CREATE TABLE audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, actor TEXT NOT NULL, operation TEXT NOT NULL, object_id BLOB);
    ")?;
    let server_id = crypto::random::<16>()?;
    tx.execute(
        "INSERT INTO vault VALUES (1,?1,?2)",
        params![&server_id[..], &key_id(&kek)[..]],
    )?;
    tx.commit()?;
    drop(conn);
    kms::upgrade_key(db, &kek)?;
    if let Some(binding) = source.binding() {
        let mut conn = open_db(db)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let meta = root::metadata(&tx, &kek)?;
        root::bind(&tx, &kek, &meta, binding, "root-protect")?;
        tx.commit()?;
    }
    Ok(())
}

pub fn valid_subject(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Local administrative provisioning, not an online unauthenticated registration endpoint.
pub fn provision(
    db: &Path,
    key_path: &Path,
    subject: &str,
    rotate: bool,
) -> LocalResult<Zeroizing<String>> {
    provision_source(db, &RootSource::Software(key_path), subject, rotate)
}
pub fn provision_source(
    db: &Path,
    source: &RootSource<'_>,
    subject: &str,
    rotate: bool,
) -> LocalResult<Zeroizing<String>> {
    if !valid_subject(subject) {
        return Err("Invalid user ID (lowercase ASCII letters, numbers, - or _)".into());
    }
    let vault = Vault::open_source(db, source)?;
    let raw = Zeroizing::new(crypto::random::<32>()?);
    let token = Zeroizing::new(hex::encode(&raw[..]));
    let digest = Sha256::digest(&raw[..]);
    let mut conn = vault.conn.lock().map_err(|_| "Database unavailable")?;
    let tx = conn.transaction()?;
    let changed = if rotate {
        tx.execute(
            "UPDATE users SET token_hash=?1 WHERE subject=?2",
            params![&digest[..], subject],
        )?
    } else {
        tx.execute(
            "INSERT INTO users VALUES (?1,?2)",
            params![subject, &digest[..]],
        )?
    };
    if changed != 1 {
        return Err("No such user".into());
    }
    tx.execute(
        "INSERT INTO audit(actor,operation) VALUES (?1,?2)",
        params![subject, if rotate { "rotate-token" } else { "provision" }],
    )?;
    tx.commit()?;
    Ok(token)
}

impl Vault {
    pub fn open(db: &Path, key_path: &Path) -> LocalResult<Self> {
        Self::open_source(db, &RootSource::Software(key_path))
    }
    pub fn open_source(db: &Path, source: &RootSource<'_>) -> LocalResult<Self> {
        let kek = source.load()?;
        let conn = open_db(db)?;
        let (server_id, binding) = {
            let tx = conn.unchecked_transaction()?;
            check_db_integrity(&tx)?;
            let meta = root::metadata(&tx, &kek)?;
            root::check_source(&meta, source.binding())?;
            if meta.legacy {
                return Err("Legacy vault: stop old server, back up, then run kms-upgrade".into());
            }
            kms::validate_keys(&tx, &kek, &meta.server, false)?;
            tx.commit()?;
            (meta.server, meta.binding)
        };
        // Additive migration for prior licensing/device features after root verification.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS licenses (
            id BLOB PRIMARY KEY CHECK(length(id)=16),
            digest BLOB NOT NULL CHECK(length(digest)=32),
            subject TEXT NOT NULL REFERENCES users(subject),
            expires INTEGER NOT NULL,
            revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS devices (
            id BLOB PRIMARY KEY CHECK(length(id)=32), subject TEXT NOT NULL REFERENCES users(subject),
            public BLOB NOT NULL CHECK(length(public) IN (41,74)), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS bound_licenses (
            id BLOB PRIMARY KEY CHECK(length(id)=16), digest BLOB NOT NULL CHECK(length(digest)=32),
            subject TEXT NOT NULL REFERENCES users(subject), expires INTEGER NOT NULL,
            device BLOB NOT NULL REFERENCES devices(id), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS device_challenges (
            nonce BLOB PRIMARY KEY CHECK(length(nonce)=32), license BLOB NOT NULL REFERENCES bound_licenses(id),
            digest BLOB NOT NULL CHECK(length(digest)=32), subject TEXT NOT NULL REFERENCES users(subject),
            expires INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS challenge_subject ON device_challenges(subject);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            kek,
            server_id,
            binding,
        })
    }
    /// Nonsecret root-policy metadata from the verified startup snapshot.
    pub fn root_protection(&self) -> kryptolith_kms::RootProtection {
        match self.binding {
            Some(b) => kryptolith_kms::RootProtection {
                provider: b.kind.as_str().into(),
                fingerprint: Some(hex::encode(b.fingerprint)),
            },
            None => kryptolith_kms::RootProtection {
                provider: "software".into(),
                fingerprint: None,
            },
        }
    }
}

fn db_error(_: rusqlite::Error) -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}
fn object_id(s: &str) -> Api<[u8; 16]> {
    let mut id = [0; 16];
    if s.len() != 32 || hex::decode_to_slice(s, &mut id).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(id)
}

fn authenticate(conn: &Connection, headers: &HeaderMap) -> Api<String> {
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mut raw = Zeroizing::new([0u8; 32]);
    if bearer.len() != 64 || hex::decode_to_slice(bearer, &mut raw[..]).is_err() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let digest = Sha256::digest(&raw[..]);
    conn.query_row(
        "SELECT subject FROM users WHERE token_hash=?1",
        params![&digest[..]],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_error)?
    .ok_or(StatusCode::UNAUTHORIZED)
}

fn aad(server: &[u8; 16], id: &[u8; 16], owner: &str) -> Vec<u8> {
    let mut out = b"KRYPT-V1:managed-dek\0".to_vec();
    out.extend_from_slice(server);
    out.extend_from_slice(id);
    out.extend_from_slice(owner.as_bytes());
    out
}
fn audit(conn: &Connection, subject: &str, op: &str, id: &[u8; 16]) -> Api<()> {
    conn.execute(
        "INSERT INTO audit(actor,operation,object_id) VALUES (?1,?2,?3)",
        params![subject, op, &id[..]],
    )
    .map_err(db_error)?;
    Ok(())
}
fn check_owner(conn: &Connection, id: &[u8; 16], subject: &str) -> Api<bool> {
    let value: Option<bool> = conn
        .query_row(
            "SELECT active FROM objects WHERE id=?1 AND owner=?2",
            params![&id[..], subject],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_error)?;
    value.ok_or(StatusCode::NOT_FOUND)
}
fn key_response(key: &crypto::Key) -> Response {
    // Transport necessarily has plaintext key bytes in its response buffers.
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        key.secret_bytes().to_vec(),
    )
        .into_response()
}
async fn no_cache(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub fn router(vault: Arc<Vault>) -> Router {
    Router::new()
        .route("/api/v3/kms/status", get(kms::status))
        .route("/api/v3/kms/audit", get(kms::audit_report))
        .route("/api/v3/kms/rotate/{expected}", post(kms::rotate_api))
        .route("/api/v1/licenses/{id}/{digest}", get(license_status))
        .route(
            "/api/v2/device-licenses/{id}/{digest}/challenge",
            post(device_challenge),
        )
        .route(
            "/api/v2/device-licenses/{id}/{digest}/proof/{nonce}",
            post(device_proof).layer(DefaultBodyLimit::max(64)),
        )
        .route("/health", get(|| async { "ok" }))
        .route("/api/v1/server-id", get(server_id))
        .route("/api/v1/containers/{id}", post(create))
        .route("/api/v1/containers/{id}/commit", post(commit))
        .route("/api/v1/containers/{id}/key-access", post(access))
        .route("/api/v1/containers/{id}/grant/{subject}", post(grant))
        .route("/api/v1/containers/{id}/revoke/{subject}", post(revoke))
        .layer(middleware::from_fn(no_cache))
        .with_state(vault)
}

async fn server_id(State(v): State<Arc<Vault>>, headers: HeaderMap) -> Api<String> {
    let conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    authenticate(&conn, &headers)?;
    Ok(hex::encode(v.server_id))
}

async fn create(
    State(v): State<Arc<Vault>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Api<Response> {
    let id = object_id(&id)?;
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let subject = authenticate(&tx, &headers)?;
    if tx
        .query_row("SELECT 1 FROM objects WHERE id=?1", params![&id[..]], |r| {
            r.get::<_, i64>(0)
        })
        .optional()
        .map_err(db_error)?
        .is_some()
    {
        return Err(StatusCode::CONFLICT);
    }
    let count: i64 = tx
        .query_row(
            "SELECT count(*) FROM objects WHERE owner=?1",
            params![&subject],
            |r| r.get(0),
        )
        .map_err(db_error)?;
    let total: i64 = tx
        .query_row("SELECT count(*) FROM objects", [], |r| r.get(0))
        .map_err(db_error)?;
    if count >= LIMIT || total >= kryptolith_kms::MAX_OBJECTS {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let dek = crypto::Key::generate().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (version, nonce, wrapped) = kms::wrap_dek(&tx, &v.kek, &v.server_id, &id, &subject, &dek)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    tx.execute(
        "INSERT INTO objects VALUES (?1,?2,?3,?4,0)",
        params![&id[..], &subject, &nonce[..], &wrapped[..]],
    )
    .map_err(db_error)?;
    tx.execute(
        "INSERT INTO kms_object_versions VALUES (?1,?2)",
        params![&id[..], version],
    )
    .map_err(db_error)?;
    audit(&tx, &subject, "create", &id)?;
    tx.commit().map_err(db_error)?;
    Ok(key_response(&dek))
}

async fn commit(
    State(v): State<Arc<Vault>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    let id = object_id(&id)?;
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let subject = authenticate(&conn, &headers)?;
    let tx = conn.transaction().map_err(db_error)?;
    if !check_owner(&tx, &id, &subject)? {
        tx.execute(
            "UPDATE objects SET active=1 WHERE id=?1 AND owner=?2",
            params![&id[..], &subject],
        )
        .map_err(db_error)?;
        audit(&tx, &subject, "commit", &id)?;
    }
    tx.commit().map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn access(
    State(v): State<Arc<Vault>>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Api<Response> {
    let id = object_id(&id)?;
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Access and audit share one consistent transaction with rotations and grants.
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let subject = authenticate(&tx, &headers)?;
    let row:Option<(String,Vec<u8>,Vec<u8>,Option<i64>)>=tx.query_row(
        "SELECT o.owner,o.nonce,o.wrapped,m.version FROM objects o LEFT JOIN kms_object_versions m ON o.id=m.id
         WHERE o.id=?1 AND (o.owner=?2 OR (o.active=1 AND EXISTS(SELECT 1 FROM grants WHERE grants.id=o.id AND grants.subject=?2)))",
        params![&id[..],&subject],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(db_error)?;
    let (owner, nonce, wrapped, version) = row.ok_or(StatusCode::NOT_FOUND)?;
    let dek = kms::unwrap_dek(
        &tx,
        &v.kek,
        &v.server_id,
        &id,
        &owner,
        nonce
            .as_slice()
            .try_into()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        wrapped
            .as_slice()
            .try_into()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        version.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    audit(&tx, &subject, "access", &id)?;
    tx.commit().map_err(db_error)?;
    Ok(key_response(&dek))
}

async fn grant(
    State(v): State<Arc<Vault>>,
    RoutePath((id, target)): RoutePath<(String, String)>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    change_grant(v, id, target, headers, true)
}
async fn revoke(
    State(v): State<Arc<Vault>>,
    RoutePath((id, target)): RoutePath<(String, String)>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    change_grant(v, id, target, headers, false)
}
fn change_grant(
    v: Arc<Vault>,
    id: String,
    target: String,
    headers: HeaderMap,
    grant: bool,
) -> Api<StatusCode> {
    let id = object_id(&id)?;
    if !valid_subject(&target) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let owner = authenticate(&conn, &headers)?;
    let tx = conn.transaction().map_err(db_error)?;
    if !check_owner(&tx, &id, &owner)? {
        return Err(StatusCode::CONFLICT);
    }
    if owner == target {
        return Err(StatusCode::BAD_REQUEST);
    } // owner recovery cannot be revoked
    if tx
        .query_row(
            "SELECT 1 FROM users WHERE subject=?1",
            params![&target],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(db_error)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    if grant {
        tx.execute(
            "INSERT OR IGNORE INTO grants VALUES (?1,?2)",
            params![&id[..], &target],
        )
        .map_err(db_error)?;
    } else {
        tx.execute(
            "DELETE FROM grants WHERE id=?1 AND subject=?2",
            params![&id[..], &target],
        )
        .map_err(db_error)?;
    }
    // Grant changes are atomic alongside their audit event. Target also recorded without secrets.
    tx.execute(
        "INSERT INTO audit(actor,operation,object_id) VALUES (?1,?2,?3)",
        params![
            &owner,
            format!("{}:{}", if grant { "grant" } else { "revoke" }, target),
            &id[..]
        ],
    )
    .map_err(db_error)?;
    tx.commit().map_err(db_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Admin-only operations: caller must have local DB and KEK access.
impl Vault {
    pub fn identity(&self) -> [u8; 16] {
        self.server_id
    }

    pub fn register_device(&self, subject: &str, public: &Path) -> LocalResult<[u8; 32]> {
        if !valid_subject(subject) {
            return Err("Invalid subject".into());
        }
        let p = kryptolith_device::read_public(public)?;
        let id = p.id();
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO devices(id,subject,public,revoked) VALUES (?1,?2,?3,0)",
            params![&id[..], subject, p.encode()],
        )?;
        tx.execute("INSERT INTO audit(actor,operation,object_id) VALUES ('local-admin','device-register',?1)",params![&id[..]])?;
        tx.commit()?;
        Ok(id)
    }
    pub fn revoke_device(&self, id: [u8; 32]) -> LocalResult<()> {
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE devices SET revoked=1 WHERE id=?1", params![&id[..]])? != 1 {
            return Err("Unknown device".into());
        }
        tx.execute("DELETE FROM device_challenges WHERE license IN (SELECT id FROM bound_licenses WHERE device=?1)",params![&id[..]])?;
        tx.execute("INSERT INTO audit(actor,operation,object_id) VALUES ('local-admin','device-revoke',?1)",params![&id[..]])?;
        tx.commit()?;
        Ok(())
    }
    pub fn list_devices(&self) -> LocalResult<Vec<(String, String, bool)>> {
        let conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let mut q =
            conn.prepare("SELECT lower(hex(id)),subject,revoked FROM devices ORDER BY subject,id")?;
        let rows = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn register_license(&self, license: &Path, trusted_public: &Path) -> LocalResult<[u8; 16]> {
        let verified = kryptolith_integrity::inspect_license(
            license,
            trusted_public,
            kryptolith_integrity::now()?,
        )?;
        let c = verified.claims;
        if c.mode != kryptolith_integrity::Mode::Online || c.server != self.server_id {
            return Err("License must be Online and bound to this vault".into());
        }
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // A separate table prevents an older v0.5 server from authorizing a bound license.
        if tx
            .query_row(
                "SELECT 1 FROM licenses WHERE id=?1 UNION SELECT 1 FROM bound_licenses WHERE id=?1",
                params![&c.id[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some()
        {
            return Err("License ID already registered".into());
        }
        if let Some(device) = c.device {
            if tx
                .query_row(
                    "SELECT 1 FROM devices WHERE id=?1 AND subject=?2 AND revoked=0",
                    params![&device[..], &c.subject],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .is_none()
            {
                return Err(
                    "Bound license requires an active registered device for its subject".into(),
                );
            }
            tx.execute("INSERT INTO bound_licenses(id,digest,subject,expires,device,revoked) VALUES (?1,?2,?3,?4,?5,0)",
                params![&c.id[..],&verified.digest[..],&c.subject,i64::try_from(c.expires)?,&device[..]])?;
        } else {
            tx.execute(
                "INSERT INTO licenses(id,digest,subject,expires,revoked) VALUES (?1,?2,?3,?4,0)",
                params![
                    &c.id[..],
                    &verified.digest[..],
                    &c.subject,
                    i64::try_from(c.expires)?
                ],
            )?;
        }
        tx.execute("INSERT INTO audit(actor,operation,object_id) VALUES ('local-admin','license-register',?1)",params![&c.id[..]])?;
        tx.commit()?;
        Ok(c.id)
    }

    pub fn revoke_license(&self, id: [u8; 16]) -> LocalResult<()> {
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE licenses SET revoked=1 WHERE id=?1",
            params![&id[..]],
        )?;
        let bound = tx.execute(
            "UPDATE bound_licenses SET revoked=1 WHERE id=?1",
            params![&id[..]],
        )?;
        if changed + bound != 1 {
            return Err("License not registered".into());
        }
        tx.execute(
            "DELETE FROM device_challenges WHERE license=?1",
            params![&id[..]],
        )?;
        tx.execute("INSERT INTO audit(actor,operation,object_id) VALUES ('local-admin','license-revoke',?1)",params![&id[..]])?;
        tx.commit()?;
        Ok(())
    }
}

async fn license_status(
    State(v): State<Arc<Vault>>,
    RoutePath((id, digest)): RoutePath<(String, String)>,
    headers: HeaderMap,
) -> Api<StatusCode> {
    let id = object_id(&id)?;
    let mut hash = [0u8; 32];
    if digest.len() != 64 || hex::decode_to_slice(digest, &mut hash).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let subject = authenticate(&conn, &headers)?;
    let at =
        i64::try_from(kryptolith_integrity::now().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let authorized=conn.query_row(
        "SELECT 1 FROM licenses WHERE id=?1 AND digest=?2 AND subject=?3 AND expires>?4 AND revoked=0",
        params![&id[..],&hash[..],subject,at],|r|r.get::<_,i64>(0)
    ).optional().map_err(db_error)?.is_some();
    if authorized {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

fn fixed_hash(s: &str) -> Api<[u8; 32]> {
    let mut b = [0; 32];
    if s.len() != 64 || hex::decode_to_slice(s, &mut b).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(b)
}
fn timestamp() -> Api<i64> {
    i64::try_from(kryptolith_integrity::now().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
fn bound_public(
    conn: &Connection,
    id: &[u8; 16],
    digest: &[u8; 32],
    subject: &str,
    now: i64,
) -> Api<Option<kryptolith_device::DevicePublic>> {
    let row:Option<(Vec<u8>,Vec<u8>)>=conn.query_row(
        "SELECT d.public,d.id FROM bound_licenses l JOIN devices d ON l.device=d.id
         WHERE l.id=?1 AND l.digest=?2 AND l.subject=?3 AND l.expires>?4 AND l.revoked=0 AND d.revoked=0 AND d.subject=l.subject",
        params![&id[..],&digest[..],subject,now],|r|Ok((r.get(0)?,r.get(1)?))
    ).optional().map_err(db_error)?;
    match row {
        None => Ok(None),
        Some((b, expected)) => {
            let p = kryptolith_device::DevicePublic::decode(&b)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if p.id().as_slice() != expected.as_slice() {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
            Ok(Some(p))
        }
    }
}
async fn device_challenge(
    State(v): State<Arc<Vault>>,
    RoutePath((id, digest)): RoutePath<(String, String)>,
    headers: HeaderMap,
) -> Api<Response> {
    let id = object_id(&id)?;
    let digest = fixed_hash(&digest)?;
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let subject = authenticate(&tx, &headers)?;
    let at = timestamp()?;
    if bound_public(&tx, &id, &digest, &subject, at)?.is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    tx.execute(
        "DELETE FROM device_challenges WHERE expires<=?1",
        params![at],
    )
    .map_err(db_error)?;
    let count: i64 = tx
        .query_row(
            "SELECT count(*) FROM device_challenges WHERE subject=?1",
            params![&subject],
            |r| r.get(0),
        )
        .map_err(db_error)?;
    if count >= 8 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let nonce = crypto::random::<32>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    tx.execute(
        "INSERT INTO device_challenges VALUES (?1,?2,?3,?4,?5)",
        params![&nonce[..], &id[..], &digest[..], subject, at + 60],
    )
    .map_err(db_error)?;
    tx.commit().map_err(db_error)?;
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        nonce.to_vec(),
    )
        .into_response())
}
async fn device_proof(
    State(v): State<Arc<Vault>>,
    RoutePath((id, digest, nonce)): RoutePath<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Api<StatusCode> {
    let id = object_id(&id)?;
    let digest = fixed_hash(&digest)?;
    let nonce = fixed_hash(&nonce)?;
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let subject = authenticate(&tx, &headers)?;
    let at = timestamp()?;
    // Consume on every matching attempt, even if proof is malformed, expired or revoked.
    let expiry:Option<i64>=tx.query_row("SELECT expires FROM device_challenges WHERE nonce=?1 AND license=?2 AND digest=?3 AND subject=?4",
        params![&nonce[..],&id[..],&digest[..],&subject],|r|r.get(0)).optional().map_err(db_error)?;
    let consumed=tx.execute("DELETE FROM device_challenges WHERE nonce=?1 AND license=?2 AND digest=?3 AND subject=?4",
        params![&nonce[..],&id[..],&digest[..],&subject]).map_err(db_error)?;
    if consumed != 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let proof: Option<[u8; 64]> = body.as_ref().try_into().ok();
    let public = bound_public(&tx, &id, &digest, &subject, at)?;
    let authorized = expiry.is_some_and(|e| at < e)
        && match (public, proof) {
            (Some(p), Some(sig)) => {
                let t = kryptolith_device::ProofTranscript {
                    online: true,
                    server: v.server_id,
                    license: id,
                    digest,
                    device: p.id(),
                    nonce,
                };
                p.verify(&t.encode(), &sig).is_ok()
            }
            _ => false,
        };
    tx.commit().map_err(db_error)?;
    if authorized {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}
