use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use kryptolith_server::{initialize, provision, router, Vault};
use std::sync::Arc;
use tower::ServiceExt;

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024).await.unwrap().to_vec();
    (status, body)
}

#[tokio::test]
async fn authenticated_ownership_grants_revoke_restart_and_token_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let kek = dir.path().join("vault.key");
    initialize(&db, &kek).unwrap();
    assert!(initialize(&db, &kek).is_err());
    let alice = provision(&db, &kek, "alice", false).unwrap();
    let bob = provision(&db, &kek, "bob", false).unwrap();
    let eve = provision(&db, &kek, "eve", false).unwrap();
    assert!(provision(&db, &kek, "alice", false).is_err());
    let app = router(Arc::new(Vault::open(&db, &kek).unwrap()));
    let base = "/api/v1/containers/0123456789abcdef0123456789abcdef";
    let key_path = format!("{base}/key-access");
    let commit_path = format!("{base}/commit");
    let grant_path = format!("{base}/grant/bob");
    let revoke_path = format!("{base}/revoke/bob");

    assert_eq!(call(&app, "GET", "/health", None).await.0, StatusCode::OK);
    assert_eq!(
        call(&app, "GET", "/api/v1/server-id", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/api/v1/server-id", Some(&"0".repeat(64)))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/api/v1/server-id", Some(&alice))
            .await
            .1
            .len(),
        32
    );
    let (status, dek) = call(&app, "POST", base, Some(&alice)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dek.len(), 32);
    assert_eq!(
        call(&app, "POST", base, Some(&bob)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&app, "POST", &key_path, Some(&bob)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(call(&app, "POST", &key_path, Some(&alice)).await.1, dek); // owner can recover pending
    assert_eq!(
        call(&app, "POST", &grant_path, Some(&alice)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&app, "POST", &commit_path, Some(&eve)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "POST", &commit_path, Some(&alice)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", &commit_path, Some(&alice)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", &grant_path, Some(&eve)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "POST", &grant_path, Some(&alice)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(call(&app, "POST", &key_path, Some(&bob)).await.1, dek);
    assert_eq!(
        call(&app, "POST", &key_path, Some(&eve)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "POST", &revoke_path, Some(&eve)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "POST", &revoke_path, Some(&alice)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", &key_path, Some(&bob)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "POST", &format!("{base}/revoke/alice"), Some(&alice))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(call(&app, "POST", &key_path, Some(&alice)).await.1, dek);
    drop(app);
    let new_token = provision(&db, &kek, "alice", true).unwrap();
    let app = router(Arc::new(Vault::open(&db, &kek).unwrap()));
    assert_eq!(
        call(&app, "POST", &key_path, Some(&alice)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(call(&app, "POST", &key_path, Some(&new_token)).await.1, dek);
    assert_eq!(
        call(&app, "POST", &key_path, Some(&bob)).await.0,
        StatusCode::NOT_FOUND
    );
    let connection = rusqlite::Connection::open(&db).unwrap();
    let wrapped: Vec<u8> = connection
        .query_row("SELECT wrapped FROM objects", [], |row| row.get(0))
        .unwrap();
    assert_eq!(wrapped.len(), 48);
    assert_ne!(&wrapped[..32], &dek[..]);
    let raw = std::fs::read(&db).unwrap();
    assert!(!raw.windows(dek.len()).any(|x| x == dek));
    assert!(!raw
        .windows(new_token.len())
        .any(|x| x == new_token.as_bytes()));
    let events: i64 = connection
        .query_row("SELECT count(*) FROM audit", [], |row| row.get(0))
        .unwrap();
    assert!(events >= 8);
}

#[test]
fn rejects_mismatched_vault_key() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.db");
    let kek = dir.path().join("a.key");
    let db2 = dir.path().join("b.db");
    let kek2 = dir.path().join("b.key");
    initialize(&db, &kek).unwrap();
    initialize(&db2, &kek2).unwrap();
    assert!(Vault::open(&db, &kek2).is_err());
}
