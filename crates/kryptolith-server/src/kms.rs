//! Versioned envelope storage and scoped local-network administrative API.
use super::*;
use axum::Json;
use kryptolith_kms::{
    AuditReport, Event, Role, Rotation, Status, VersionInfo, MAX_EVENTS, MAX_OBJECTS, MAX_VERSIONS,
};
use ring::hmac;
use rusqlite::TransactionBehavior;

pub(crate) fn root_id(key: &crypto::Key) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Kryptolith KMS root verifier v2\0");
    hash.update(key.secret_bytes());
    hash.finalize().into()
}
fn version_aad(server: &[u8; 16], version: i64) -> Vec<u8> {
    let mut out = b"KRYPT-KMS-V1:version-kek\0".to_vec();
    out.extend(server);
    out.extend(version.to_le_bytes());
    out
}
fn dek_aad(server: &[u8; 16], version: i64, id: &[u8; 16], owner: &str) -> Vec<u8> {
    let mut out = b"KRYPT-KMS-V1:object-dek\0".to_vec();
    out.extend(server);
    out.extend(version.to_le_bytes());
    out.extend(id);
    out.extend(owner.as_bytes());
    out
}
fn schema(tx: &Connection) -> LocalResult<()> {
    tx.execute_batch("
    CREATE TABLE kms_versions(version INTEGER PRIMARY KEY CHECK(version BETWEEN 1 AND 256), created INTEGER NOT NULL,
      nonce BLOB NOT NULL CHECK(length(nonce)=24), wrapped BLOB NOT NULL CHECK(length(wrapped)=48));
    CREATE TABLE kms_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), active INTEGER NOT NULL REFERENCES kms_versions(version),
      event_seq INTEGER NOT NULL CHECK(event_seq>=0), event_tag BLOB NOT NULL CHECK(length(event_tag)=32));
    CREATE TABLE kms_object_versions(id BLOB PRIMARY KEY REFERENCES objects(id), version INTEGER NOT NULL REFERENCES kms_versions(version));
    CREATE TABLE kms_admins(subject TEXT PRIMARY KEY, token_hash BLOB UNIQUE NOT NULL CHECK(length(token_hash)=32),
      role TEXT NOT NULL CHECK(role IN ('operator','auditor')), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)));
    CREATE TABLE kms_events(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL,
      detail TEXT NOT NULL, tag BLOB NOT NULL CHECK(length(tag)=32));
    ")?;
    Ok(())
}
pub(crate) fn version_key(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    version: i64,
) -> LocalResult<crypto::Key> {
    if !(1..=MAX_VERSIONS).contains(&version) {
        return Err("Invalid KEK version".into());
    }
    let (nonce, wrapped): (Vec<u8>, Vec<u8>) = conn.query_row(
        "SELECT nonce,wrapped FROM kms_versions WHERE version=?1",
        [version],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(crypto::unwrap(
        wrapped.as_slice().try_into()?,
        root,
        nonce.as_slice().try_into()?,
        &version_aad(server, version),
    )?)
}
fn insert_version(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    version: i64,
) -> LocalResult<crypto::Key> {
    let key = crypto::Key::generate()?;
    let nonce = crypto::random::<24>()?;
    let wrapped = crypto::wrap(&key, root, &nonce, &version_aad(server, version))?;
    conn.execute(
        "INSERT INTO kms_versions VALUES (?1,?2,?3,?4)",
        params![
            version,
            i64::try_from(kryptolith_integrity::now()?)?,
            &nonce[..],
            &wrapped[..]
        ],
    )?;
    Ok(key)
}
pub(crate) fn active_version(conn: &Connection) -> LocalResult<i64> {
    let v = conn.query_row("SELECT active FROM kms_state WHERE singleton=1", [], |r| {
        r.get(0)
    })?;
    if !(1..=MAX_VERSIONS).contains(&v) {
        return Err("Invalid active KEK version".into());
    }
    Ok(v)
}
pub(crate) fn wrap_dek(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    id: &[u8; 16],
    owner: &str,
    dek: &crypto::Key,
) -> LocalResult<(i64, [u8; 24], [u8; 48])> {
    let version = active_version(conn)?;
    let kek = version_key(conn, root, server, version)?;
    let nonce = crypto::random::<24>()?;
    let wrapped = crypto::wrap(dek, &kek, &nonce, &dek_aad(server, version, id, owner))?;
    Ok((version, nonce, wrapped))
}
pub(crate) fn unwrap_dek(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    id: &[u8; 16],
    owner: &str,
    nonce: &[u8; 24],
    wrapped: &[u8; 48],
    version: i64,
) -> LocalResult<crypto::Key> {
    let kek = version_key(conn, root, server, version)?;
    Ok(crypto::unwrap(
        wrapped,
        &kek,
        nonce,
        &dek_aad(server, version, id, owner),
    )?)
}
#[derive(Debug)]
struct Object {
    id: [u8; 16],
    owner: String,
    nonce: [u8; 24],
    wrapped: [u8; 48],
    version: Option<i64>,
}
fn objects(conn: &Connection, legacy: bool) -> LocalResult<Vec<Object>> {
    let sql = if legacy {
        "SELECT id,owner,nonce,wrapped,NULL FROM objects LIMIT 10001"
    } else {
        "SELECT o.id,o.owner,o.nonce,o.wrapped,m.version FROM objects o LEFT JOIN kms_object_versions m ON o.id=m.id LIMIT 10001"
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut objects = Vec::new();
    while let Some(r) = rows.next()? {
        if objects.len() >= MAX_OBJECTS as usize {
            return Err("Vault exceeds experimental 10000-object limit".into());
        }
        let (id, owner, nonce, wrapped, version): (Vec<u8>, String, Vec<u8>, Vec<u8>, Option<i64>) =
            (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
        if !valid_subject(&owner) {
            return Err("Invalid stored object owner".into());
        }
        if !legacy && version.is_none() {
            return Err("Missing KMS object version; stop and inspect vault".into());
        }
        objects.push(Object {
            id: id.try_into().map_err(|_| "Invalid object ID")?,
            owner,
            nonce: nonce.try_into().map_err(|_| "Invalid object nonce")?,
            wrapped: wrapped.try_into().map_err(|_| "Invalid wrapped DEK")?,
            version,
        });
    }
    Ok(objects)
}
fn rewrap_object(
    conn: &Connection,
    server: &[u8; 16],
    object: &Object,
    dek: &crypto::Key,
    new_kek: &crypto::Key,
    version: i64,
    legacy: bool,
) -> LocalResult<()> {
    let nonce = crypto::random::<24>()?;
    let wrapped = crypto::wrap(
        dek,
        new_kek,
        &nonce,
        &dek_aad(server, version, &object.id, &object.owner),
    )?;
    if conn.execute(
        "UPDATE objects SET nonce=?1,wrapped=?2 WHERE id=?3",
        params![&nonce[..], &wrapped[..], &object.id[..]],
    )? != 1
    {
        return Err("Object disappeared".into());
    }
    let sql = if legacy {
        "INSERT INTO kms_object_versions(id,version) VALUES (?1,?2)"
    } else {
        "UPDATE kms_object_versions SET version=?2 WHERE id=?1"
    };
    if conn.execute(sql, params![&object.id[..], version])? != 1 {
        return Err("Object version update failed".into());
    }
    Ok(())
}
/// Explicit legacy migration. Caller must stop all older server processes and back up first.
pub fn upgrade(db: &Path, key_path: &Path) -> LocalResult<i64> {
    let root = read_key(key_path)?;
    upgrade_key(db, &root)
}
pub(crate) fn upgrade_key(db: &Path, root: &crypto::Key) -> LocalResult<i64> {
    let mut conn = open_db(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_db_integrity(&tx)?;
    let (id, fingerprint): (Vec<u8>, Vec<u8>) = tx.query_row(
        "SELECT server_id,key_id FROM vault WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let server: [u8; 16] = id.try_into().map_err(|_| "Invalid vault ID")?;
    if fingerprint.as_slice() != key_id(root) {
        return Err("Legacy vault/root mismatch, or already upgraded".into());
    }
    let objects = objects(&tx, true)?;
    schema(&tx)?;
    let kek = insert_version(&tx, root, &server, 1)?;
    tx.execute(
        "INSERT INTO kms_state VALUES (1,1,0,?1)",
        params![&[0u8; 32][..]],
    )?;
    for o in &objects {
        let dek = crypto::unwrap(&o.wrapped, root, &o.nonce, &aad(&server, &o.id, &o.owner))?;
        rewrap_object(&tx, &server, o, &dek, &kek, 1, true)?;
    }
    // Old binaries compare the legacy verifier and will refuse to open the migrated DB.
    tx.execute(
        "UPDATE vault SET key_id=?1 WHERE singleton=1",
        params![&root_id(root)[..]],
    )?;
    append_event(
        &tx,
        root,
        &server,
        "local-admin",
        "upgrade",
        &format!("legacy_objects={}", objects.len()),
    )?;
    tx.commit()?;
    Ok(objects.len() as i64)
}
pub(crate) fn validate_keys(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    legacy: bool,
) -> LocalResult<()> {
    if !legacy {
        let active = active_version(conn)?;
        let highest: i64 =
            conn.query_row("SELECT max(version) FROM kms_versions", [], |r| r.get(0))?;
        if highest != active {
            return Err("Active KEK is not latest version".into());
        }
        for v in 1..=highest {
            version_key(conn, root, server, v)?;
        }
        verify_audit(conn, root, server)?;
    }
    for o in objects(conn, legacy)? {
        if legacy {
            crypto::unwrap(&o.wrapped, root, &o.nonce, &aad(server, &o.id, &o.owner))?;
        } else {
            unwrap_dek(
                conn,
                root,
                server,
                &o.id,
                &o.owner,
                &o.nonce,
                &o.wrapped,
                o.version.ok_or("Missing object version")?,
            )?;
        }
    }
    Ok(())
}
fn event_key(root: &crypto::Key) -> hmac::Key {
    let master = hmac::Key::new(hmac::HMAC_SHA256, root.secret_bytes());
    let derived = hmac::sign(&master, b"Kryptolith KMS audit key v1\0");
    hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref())
}
fn event_tag(root: &crypto::Key, server: &[u8; 16], prev: &[u8; 32], event: &Event) -> [u8; 32] {
    let mut data = b"Kryptolith KMS audit event v1\0".to_vec();
    data.extend(server);
    data.extend(prev);
    data.extend(event.sequence.to_le_bytes());
    data.extend(event.at.to_le_bytes());
    for s in [&event.actor, &event.operation, &event.detail] {
        data.extend((s.len() as u64).to_le_bytes());
        data.extend(s.as_bytes());
    }
    hmac::sign(&event_key(root), &data)
        .as_ref()
        .try_into()
        .expect("HMAC SHA-256 length")
}
fn state_head(conn: &Connection) -> LocalResult<(i64, [u8; 32])> {
    let (n, t): (i64, Vec<u8>) = conn.query_row(
        "SELECT event_seq,event_tag FROM kms_state WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if !(0..=MAX_EVENTS).contains(&n) {
        return Err("Invalid KMS audit head".into());
    }
    Ok((n, t.try_into().map_err(|_| "Invalid audit head tag")?))
}
pub(crate) fn append_event(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
    actor: &str,
    operation: &str,
    detail: &str,
) -> LocalResult<()> {
    let (n, prev) = state_head(conn)?;
    if n >= MAX_EVENTS {
        return Err("Experimental KMS audit event limit reached".into());
    }
    let event = Event {
        sequence: n + 1,
        at: i64::try_from(kryptolith_integrity::now()?)?,
        actor: actor.to_owned(),
        operation: operation.to_owned(),
        detail: detail.to_owned(),
    };
    let tag = event_tag(root, server, &prev, &event);
    conn.execute(
        "INSERT INTO kms_events VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            event.sequence,
            event.at,
            event.actor,
            event.operation,
            event.detail,
            &tag[..]
        ],
    )?;
    conn.execute(
        "UPDATE kms_state SET event_seq=?1,event_tag=?2 WHERE singleton=1",
        params![event.sequence, &tag[..]],
    )?;
    Ok(())
}
fn verify_audit(
    conn: &Connection,
    root: &crypto::Key,
    server: &[u8; 16],
) -> LocalResult<AuditReport> {
    let (head, head_tag) = state_head(conn)?;
    let mut stmt = conn.prepare(
        "SELECT seq,at,actor,operation,detail,tag FROM kms_events ORDER BY seq LIMIT 100001",
    )?;
    let mut rows = stmt.query([])?;
    let mut sequence = 0i64;
    let mut prev = [0u8; 32];
    let mut recent = std::collections::VecDeque::new();
    while let Some(r) = rows.next()? {
        let event = Event {
            sequence: r.get(0)?,
            at: r.get(1)?,
            actor: r.get(2)?,
            operation: r.get(3)?,
            detail: r.get(4)?,
        };
        let stored: Vec<u8> = r.get(5)?;
        if event.sequence != sequence + 1
            || event.sequence > MAX_EVENTS
            || event.actor.len() > 80
            || event.operation.len() > 64
            || event.detail.len() > 128
        {
            return Err("KMS audit sequence or field invalid".into());
        }
        let expected = event_tag(root, server, &prev, &event);
        // Tags authenticate records, not an external timestamp or anti-rollback guarantee.
        if expected.as_slice() != stored.as_slice() {
            return Err("KMS audit integrity failure".into());
        }
        sequence = event.sequence;
        prev = expected;
        if recent.len() == 100 {
            recent.pop_front();
        }
        recent.push_back(event);
    }
    if sequence != head || prev != head_tag {
        return Err("KMS audit head mismatch".into());
    }
    Ok(AuditReport {
        integrity_verified: true,
        total: sequence,
        recent: recent.into_iter().rev().collect(),
    })
}
fn admin_hash(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Kryptolith KMS admin token v1\0");
    h.update(raw);
    h.finalize().into()
}
fn admin_auth(conn: &Connection, headers: &HeaderMap) -> Api<(String, Role)> {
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
    let hash = admin_hash(&raw[..]);
    let (subject, role): (String, String) = conn
        .query_row(
            "SELECT subject,role FROM kms_admins WHERE token_hash=?1 AND revoked=0",
            params![&hash[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_error)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok((
        subject,
        Role::parse(&role).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}
impl Vault {
    pub fn kms_admin_add(&self, subject: &str, role: Role) -> LocalResult<Zeroizing<String>> {
        self.kms_admin_token(subject, Some(role))
    }
    pub fn kms_admin_rotate(&self, subject: &str) -> LocalResult<Zeroizing<String>> {
        self.kms_admin_token(subject, None)
    }
    fn kms_admin_token(&self, subject: &str, role: Option<Role>) -> LocalResult<Zeroizing<String>> {
        if !valid_subject(subject) {
            return Err("Invalid admin ID".into());
        }
        let raw = Zeroizing::new(crypto::random::<32>()?);
        let token = Zeroizing::new(hex::encode(&raw[..]));
        let hash = admin_hash(&raw[..]);
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_audit(&tx, &self.kek, &self.server_id)?;
        if let Some(role) = role {
            tx.execute(
                "INSERT INTO kms_admins VALUES (?1,?2,?3,0)",
                params![subject, &hash[..], role.as_str()],
            )?;
            append_event(
                &tx,
                &self.kek,
                &self.server_id,
                "local-admin",
                "admin-add",
                &format!("{subject}:{}", role.as_str()),
            )?;
        } else {
            if tx.execute(
                "UPDATE kms_admins SET token_hash=?1 WHERE subject=?2 AND revoked=0",
                params![&hash[..], subject],
            )? != 1
            {
                return Err("Unknown or revoked administrator".into());
            }
            append_event(
                &tx,
                &self.kek,
                &self.server_id,
                "local-admin",
                "admin-token-rotate",
                subject,
            )?;
        }
        tx.commit()?;
        Ok(token)
    }
    pub fn kms_admin_revoke(&self, subject: &str) -> LocalResult<()> {
        if !valid_subject(subject) {
            return Err("Invalid admin ID".into());
        }
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_audit(&tx, &self.kek, &self.server_id)?;
        if tx.execute(
            "UPDATE kms_admins SET revoked=1 WHERE subject=?1 AND revoked=0",
            [subject],
        )? != 1
        {
            return Err("Unknown or revoked administrator".into());
        }
        append_event(
            &tx,
            &self.kek,
            &self.server_id,
            "local-admin",
            "admin-revoke",
            subject,
        )?;
        tx.commit()?;
        Ok(())
    }
    /// Local recovery operator uses the same atomic rotation path as the scoped API.
    pub fn kms_rotate_local(&self, expected: i64) -> LocalResult<Rotation> {
        let mut conn = self.conn.lock().map_err(|_| "Database unavailable")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = rotate(&tx, self, expected, "local-admin")?;
        tx.commit()?;
        Ok(result)
    }
}
fn rotate(tx: &Connection, v: &Vault, expected: i64, actor: &str) -> LocalResult<Rotation> {
    verify_audit(tx, &v.kek, &v.server_id)?;
    let previous = active_version(tx)?;
    if expected != previous {
        return Err("Active version changed; refresh status".into());
    }
    if previous >= MAX_VERSIONS {
        return Err("KEK version limit reached".into());
    }
    let version = previous + 1;
    let objects = objects(tx, false)?;
    let new_kek = insert_version(tx, &v.kek, &v.server_id, version)?;
    // No deletes: older KEKs retained; all existing DEKs rewrapped within this transaction.
    for o in &objects {
        let dek = unwrap_dek(
            tx,
            &v.kek,
            &v.server_id,
            &o.id,
            &o.owner,
            &o.nonce,
            &o.wrapped,
            o.version.ok_or("Missing version")?,
        )?;
        rewrap_object(tx, &v.server_id, o, &dek, &new_kek, version, false)?;
    }
    tx.execute(
        "UPDATE kms_state SET active=?1 WHERE singleton=1",
        [version],
    )?;
    append_event(
        tx,
        &v.kek,
        &v.server_id,
        actor,
        "kek-rotate",
        &format!("{previous}->{version};objects={}", objects.len()),
    )?;
    Ok(Rotation {
        previous_version: previous,
        active_version: version,
        rewrapped: objects.len() as i64,
    })
}
pub(crate) async fn status(State(v): State<Arc<Vault>>, headers: HeaderMap) -> Api<Json<Status>> {
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Consistent read snapshot even if a separate local administrator rotates.
    let tx = conn.transaction().map_err(db_error)?;
    let (_, role) = admin_auth(&tx, &headers)?;
    let active = active_version(&tx).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let objects: i64 = tx
        .query_row("SELECT count(*) FROM objects", [], |r| r.get(0))
        .map_err(db_error)?;
    let versions = {
        let mut stmt=tx.prepare("SELECT v.version,v.created,count(m.id) FROM kms_versions v LEFT JOIN kms_object_versions m ON v.version=m.version GROUP BY v.version ORDER BY v.version").map_err(db_error)?;
        let rows = stmt
            .query_map([], |r| {
                let version: i64 = r.get(0)?;
                Ok(VersionInfo {
                    version,
                    created: r.get(1)?,
                    objects: r.get(2)?,
                    active: version == active,
                })
            })
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)?;
        rows
    };
    tx.commit().map_err(db_error)?;
    Ok(Json(Status {
        server_id: hex::encode(v.server_id),
        role,
        active_version: active,
        objects,
        versions,
        root_protection: Some(v.root_protection()),
    }))
}
pub(crate) async fn audit_report(
    State(v): State<Arc<Vault>>,
    headers: HeaderMap,
) -> Api<Json<AuditReport>> {
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = conn.transaction().map_err(db_error)?;
    let (_, role) = admin_auth(&tx, &headers)?;
    if role != Role::Auditor {
        return Err(StatusCode::FORBIDDEN);
    }
    let report =
        verify_audit(&tx, &v.kek, &v.server_id).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    tx.commit().map_err(db_error)?;
    Ok(Json(report))
}
pub(crate) async fn rotate_api(
    State(v): State<Arc<Vault>>,
    RoutePath(expected): RoutePath<i64>,
    headers: HeaderMap,
) -> Api<Json<Rotation>> {
    let mut conn = v
        .conn
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_error)?;
    let (actor, role) = admin_auth(&tx, &headers)?;
    if role != Role::Operator {
        return Err(StatusCode::FORBIDDEN);
    }
    if active_version(&tx).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)? != expected {
        return Err(StatusCode::CONFLICT);
    }
    let result = rotate(&tx, &v, expected, &format!("kms:{actor}"))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    tx.commit().map_err(db_error)?;
    Ok(Json(result))
}
