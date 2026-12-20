use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use kryptolith_server::{backup_vault, initialize, provision, restore_vault, router, Vault};
use rusqlite::Connection;
use std::{fs, sync::Arc};
use tower::ServiceExt;

#[test]
fn rejects_broken_relations_truncated_db_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.sqlite");
    let key = dir.path().join("vault.key");
    initialize(&db, &key).unwrap();
    provision(&db, &key, "alice", false).unwrap();
    let good = Vault::open(&db, &key).unwrap();
    drop(good);
    let bytes = fs::read(&db).unwrap();
    let truncated = dir.path().join("truncated.sqlite");
    fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    assert!(Vault::open(&truncated, &key).is_err());
    let broken = dir.path().join("orphan.sqlite");
    fs::copy(&db, &broken).unwrap();
    let c = Connection::open(&broken).unwrap();
    c.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO grants(id, subject) VALUES (zeroblob(16), 'missing-user');").unwrap();
    drop(c);
    // Crypto keys and verifier are unchanged, but integrity validation denies the inconsistent snapshot.
    assert!(Vault::open(&broken, &key).is_err());
    let bad_backup = dir.path().join("rejected.kbackup");
    assert!(backup_vault(&broken, &key, &bad_backup, b"synthetic test password").is_err());
    assert!(!bad_backup.exists());
    #[cfg(unix)]
    {
        let link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        assert!(Vault::open(&link, &key).is_err());
    }
    assert_eq!(fs::read(&db).unwrap(), bytes);
}

#[test]
fn backup_corruption_does_not_publish_destination() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("vault.sqlite");
    let key = d.path().join("vault.key");
    let backup = d.path().join("snapshot.kbackup");
    let target = d.path().join("recovered");
    let invalid = d.path().join("mutated.kbackup");
    let pw = b"synthetic test password";
    initialize(&db, &key).unwrap();
    backup_vault(&db, &key, &backup, pw).unwrap();
    let bytes = fs::read(&backup).unwrap();
    for cut in [0, 1, 7, 55, 56, bytes.len() - 17, bytes.len() - 1] {
        fs::write(&invalid, &bytes[..cut]).unwrap();
        assert!(restore_vault(&invalid, &target, pw).is_err());
        assert!(!target.exists());
    }
    for offset in [0, 8, 24, 48, 56, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        fs::write(&invalid, bad).unwrap();
        assert!(restore_vault(&invalid, &target, pw).is_err());
        assert!(!target.exists());
    }
    let mut bad = bytes.clone();
    bad.push(0);
    fs::write(&invalid, bad).unwrap();
    assert!(restore_vault(&invalid, &target, pw).is_err());
    assert!(!target.exists());
    assert_eq!(fs::read(&backup).unwrap(), bytes);
    restore_vault(&backup, &target, pw).unwrap();
    assert!(Vault::open(&target.join("vault.sqlite"), &target.join("vault.key")).is_ok());
}

#[tokio::test]
async fn malformed_http_fields_never_create_objects() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("vault.sqlite");
    let key = d.path().join("vault.key");
    initialize(&db, &key).unwrap();
    let user = provision(&db, &key, "alice", false).unwrap();
    let app = router(Arc::new(Vault::open(&db, &key).unwrap()));
    let good = format!("Bearer {}", &*user);
    let object = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let good_path = format!("/api/v1/containers/{object}");
    let mut cases = Vec::new();
    for token in [
        "".into(),
        "Bearer ".into(),
        "bearer x".into(),
        format!("Bearer {}", "g".repeat(64)),
        format!("Bearer {}", "0".repeat(63)),
        format!("Bearer {}", "0".repeat(65)),
        format!("Bearer {}", "0".repeat(4096)),
        format!("{good} extra"),
    ] {
        cases.push(
            Request::builder()
                .method("POST")
                .uri(&good_path)
                .header("Authorization", token)
                .body(Body::empty())
                .unwrap(),
        );
    }
    cases.push(
        Request::builder()
            .method("POST")
            .uri(&good_path)
            .header("Authorization", &good)
            .header("Authorization", &good)
            .body(Body::empty())
            .unwrap(),
    );
    for id in [
        "a",
        "%00",
        "%2f",
        "gggggggggggggggggggggggggggggggg",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        cases.push(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/containers/{id}"))
                .header("Authorization", &good)
                .body(Body::empty())
                .unwrap(),
        );
    }
    let proof = format!(
        "/api/v2/device-licenses/{object}/{}/proof/{}",
        "a".repeat(64),
        "b".repeat(64)
    );
    for n in [0, 1, 63, 64, 65, 4096] {
        cases.push(
            Request::builder()
                .method("POST")
                .uri(&proof)
                .header("Authorization", &good)
                .body(Body::from(vec![0u8; n]))
                .unwrap(),
        );
    }
    for req in cases {
        let res = app.clone().oneshot(req).await.unwrap();
        assert!(
            res.status().is_client_error(),
            "unexpected status {:?}",
            res.status()
        );
        assert_eq!(res.headers()["cache-control"], "no-store");
        let body = to_bytes(res.into_body(), 1024).await.unwrap();
        assert!(body.len() < 1024);
    }
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM objects", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    let res = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}
