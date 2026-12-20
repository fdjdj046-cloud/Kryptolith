use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use kryptolith_kms::{AuditReport, Role, Rotation, Status};
use kryptolith_server::{
    backup_vault, initialize, provision, restore_vault, router, upgrade, Vault,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;
use zeroize::Zeroizing;
async fn call(app: &Router, method: &str, path: &str, token: &str) -> (StatusCode, Vec<u8>) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    assert_eq!(res.headers()["cache-control"], "no-store");
    (
        status,
        to_bytes(res.into_body(), kryptolith_kms::MAX_RESPONSE)
            .await
            .unwrap()
            .to_vec(),
    )
}
#[tokio::test]
async fn rotation_role_isolation_restart_and_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.sqlite");
    let key = dir.path().join("vault.key");
    initialize(&db, &key).unwrap();
    let user = provision(&db, &key, "alice", false).unwrap();
    let bob = provision(&db, &key, "bob", false).unwrap();
    let vault = Arc::new(Vault::open(&db, &key).unwrap());
    let op = vault.kms_admin_add("operator", Role::Operator).unwrap();
    let auditor = vault.kms_admin_add("auditor", Role::Auditor).unwrap();
    let app = router(vault.clone());
    let object = "/api/v1/containers/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let access = format!("{object}/key-access");
    let status = "/api/v3/kms/status";
    let audit = "/api/v3/kms/audit";
    let rotation = "/api/v3/kms/rotate/1";
    assert_eq!(
        call(&app, "GET", status, &user).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "POST", object, &op).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(call(&app, "GET", audit, &op).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        call(&app, "POST", rotation, &auditor).await.0,
        StatusCode::FORBIDDEN
    );
    let (code, dek) = call(&app, "POST", object, &user).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        call(&app, "POST", &format!("{object}/commit"), &user)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", &format!("{object}/grant/bob"), &user)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (code, body) = call(&app, "POST", rotation, &op).await;
    assert_eq!(code, StatusCode::OK);
    let rotated: Rotation = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (
            rotated.previous_version,
            rotated.active_version,
            rotated.rewrapped
        ),
        (1, 2, 1)
    );
    assert_eq!(
        call(&app, "POST", rotation, &op).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(call(&app, "POST", &access, &bob).await.1, dek);
    let data: Status =
        serde_json::from_slice(&call(&app, "GET", status, &auditor).await.1).unwrap();
    assert_eq!(data.active_version, 2);
    assert_eq!(data.versions.len(), 2);
    assert_eq!(data.versions[0].objects, 0);
    assert_eq!(data.versions[1].objects, 1);
    let report: AuditReport =
        serde_json::from_slice(&call(&app, "GET", audit, &auditor).await.1).unwrap();
    assert!(report.integrity_verified);
    assert_eq!(report.total, 4);
    let op2 = vault.kms_admin_rotate("operator").unwrap();
    assert_eq!(
        call(&app, "GET", status, &op).await.0,
        StatusCode::UNAUTHORIZED
    );
    drop(app);
    drop(vault);
    let vault = Arc::new(Vault::open(&db, &key).unwrap());
    let app = router(vault.clone());
    assert_eq!(call(&app, "POST", &access, &user).await.1, dek);
    let conn = Connection::open(&db).unwrap();
    let raw = std::fs::read(&db).unwrap();
    assert!(!raw.windows(32).any(|w| w == dek));
    assert!(!raw.windows(64).any(|w| w == op2.as_bytes()));
    let old: Vec<u8> = conn
        .query_row("SELECT wrapped FROM objects", [], |r| r.get(0))
        .unwrap();
    conn.execute("UPDATE objects SET wrapped=zeroblob(48)", [])
        .unwrap();
    assert_eq!(
        call(&app, "POST", "/api/v3/kms/rotate/2", &op2).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        conn.query_row("SELECT active FROM kms_state", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM kms_versions", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    conn.execute("UPDATE objects SET wrapped=?1", [old])
        .unwrap();
    vault.kms_admin_revoke("operator").unwrap();
    assert_eq!(
        call(&app, "GET", status, &op2).await.0,
        StatusCode::UNAUTHORIZED
    );
    conn.execute("UPDATE kms_events SET detail='tamper' WHERE seq=1", [])
        .unwrap();
    assert_eq!(
        call(&app, "GET", audit, &auditor).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(Vault::open(&db, &key).is_err());
}
#[tokio::test]
async fn encrypted_snapshot_restores_exact_keys_and_rejects_bad_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.sqlite");
    let key = dir.path().join("vault.key");
    let backup = dir.path().join("snapshot.kbackup");
    initialize(&db, &key).unwrap();
    let user = provision(&db, &key, "alice", false).unwrap();
    let vault = Arc::new(Vault::open(&db, &key).unwrap());
    let app = router(vault.clone());
    let object = "/api/v1/containers/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let (_, dek) = call(&app, "POST", object, &user).await;
    assert_eq!(dek.len(), 32);
    vault.kms_rotate_local(1).unwrap();
    let pw = b"synthetic-backup-test-password";
    backup_vault(&db, &key, &backup, pw).unwrap();
    assert!(backup_vault(&db, &key, &backup, pw).is_err());
    let restore = dir.path().join("restore");
    assert!(restore_vault(&backup, &restore, b"incorrect-test-password").is_err());
    assert!(!restore.exists());
    let bytes = std::fs::read(&backup).unwrap();
    let corrupt = dir.path().join("corrupt");
    let mut changed = bytes.clone();
    changed[120] ^= 1;
    std::fs::write(&corrupt, changed).unwrap();
    assert!(restore_vault(&corrupt, &restore, pw).is_err());
    assert!(!restore.exists());
    std::fs::write(&corrupt, &bytes[..bytes.len() - 1]).unwrap();
    assert!(restore_vault(&corrupt, &restore, pw).is_err());
    assert!(!restore.exists());
    restore_vault(&backup, &restore, pw).unwrap();
    assert!(restore_vault(&backup, &restore, pw).is_err());
    let restored =
        Arc::new(Vault::open(&restore.join("vault.sqlite"), &restore.join("vault.key")).unwrap());
    assert_eq!(
        call(
            &router(restored),
            "POST",
            &format!("{object}/key-access"),
            &user
        )
        .await
        .1,
        dek
    );
}
#[tokio::test]
async fn explicit_legacy_migration_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("legacy.sqlite");
    let key = dir.path().join("root.key");
    let raw = [7u8; 32];
    std::fs::write(&key, raw).unwrap();
    let root = kryptolith_crypto::Key::from_secret(Zeroizing::new(raw));
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TABLE vault(singleton INTEGER PRIMARY KEY,server_id BLOB,key_id BLOB);CREATE TABLE users(subject TEXT PRIMARY KEY,token_hash BLOB);CREATE TABLE objects(id BLOB PRIMARY KEY,owner TEXT NOT NULL,nonce BLOB NOT NULL,wrapped BLOB NOT NULL,active INTEGER NOT NULL);CREATE TABLE grants(id BLOB,subject TEXT);CREATE TABLE audit(seq INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP,actor TEXT,operation TEXT,object_id BLOB);").unwrap();
    let server = [3u8; 16];
    let id = [4u8; 16];
    let nonce = [5u8; 24];
    let dek = kryptolith_crypto::Key::generate().unwrap();
    let mut hash = Sha256::new();
    hash.update(b"Kryptolith local vault key verifier v1\0");
    hash.update(raw);
    let verifier = hash.finalize();
    conn.execute(
        "INSERT INTO vault VALUES(1,?1,?2)",
        params![&server[..], &verifier[..]],
    )
    .unwrap();
    let token_raw = [9u8; 32];
    let token = hex::encode(token_raw);
    let digest = Sha256::digest(token_raw);
    conn.execute("INSERT INTO users VALUES('alice',?1)", [&digest[..]])
        .unwrap();
    let mut aad = b"KRYPT-V1:managed-dek\0".to_vec();
    aad.extend(server);
    aad.extend(id);
    aad.extend(b"alice");
    let wrapped = kryptolith_crypto::wrap(&dek, &root, &nonce, &aad).unwrap();
    conn.execute(
        "INSERT INTO objects VALUES(?1,'alice',?2,zeroblob(48),1)",
        params![&id[..], &nonce[..]],
    )
    .unwrap();
    assert!(Vault::open(&db, &key).is_err());
    assert!(upgrade(&db, &key).is_err());
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='kms_state'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    conn.execute("UPDATE objects SET wrapped=?1", [&wrapped[..]])
        .unwrap();
    let backup = dir.path().join("legacy.kbackup");
    let recovered = dir.path().join("legacy-recovery");
    let pw = b"synthetic legacy recovery test only";
    backup_vault(&db, &key, &backup, pw).unwrap();
    restore_vault(&backup, &recovered, pw).unwrap();
    assert!(Vault::open(
        &recovered.join("vault.sqlite"),
        &recovered.join("vault.key")
    )
    .is_err());
    assert_eq!(
        upgrade(
            &recovered.join("vault.sqlite"),
            &recovered.join("vault.key")
        )
        .unwrap(),
        1
    );
    assert_eq!(upgrade(&db, &key).unwrap(), 1);
    let app = router(Arc::new(
        Vault::open(
            &recovered.join("vault.sqlite"),
            &recovered.join("vault.key"),
        )
        .unwrap(),
    ));
    let (status, bytes) = call(
        &app,
        "POST",
        &format!("/api/v1/containers/{}/key-access", hex::encode(id)),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, dek.secret_bytes());
    assert!(Vault::open(&db, &key).is_ok());
    assert!(upgrade(&db, &key).is_err());
}
