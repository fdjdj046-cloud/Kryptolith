use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use kryptolith_device::{DeviceSigner, ProofTranscript, SoftwareDevice};
use kryptolith_integrity::{self as integrity, Issue};
use kryptolith_server::{initialize, provision, router, Vault};
use std::sync::Arc;
use tower::ServiceExt;
async fn call(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.headers()["cache-control"], "no-store");
    let status = res.status();
    (
        status,
        to_bytes(res.into_body(), 1024).await.unwrap().to_vec(),
    )
}
#[tokio::test]
async fn bound_proofs_one_use_expiry_isolation_revocation_and_no_legacy_downgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let p = |n: &str| tmp.path().join(n);
    let db = p("vault.db");
    let kek = p("vault.key");
    initialize(&db, &kek).unwrap();
    let alice = provision(&db, &kek, "alice", false).unwrap();
    let bob = provision(&db, &kek, "bob", false).unwrap();
    let vault = Arc::new(Vault::open(&db, &kek).unwrap());
    let server = vault.identity();
    let pass = b"public test password 123";
    let key = p("issuer.kkey");
    let public = p("issuer.kpub");
    let devkey = p("device.kdkey");
    let devpub = p("device.kdev");
    let lic = p("bound.klic");
    integrity::generate_key(&key, pass).unwrap();
    integrity::export_public(&key, &public, pass).unwrap();
    kryptolith_device::generate_software(&devkey, pass).unwrap();
    let signer = SoftwareDevice::open(&devkey, pass).unwrap();
    let id = kryptolith_device::export_public(&signer, &devpub).unwrap();
    let c = integrity::issue_bound_license(
        &key,
        &lic,
        pass,
        Issue {
            product: "demo-app",
            subject: "alice",
            days: 1,
            server: Some(server),
        },
        signer.public(),
    )
    .unwrap();
    assert!(vault.register_license(&lic, &public).is_err());
    vault.register_device("alice", &devpub).unwrap();
    assert!(vault.register_device("bob", &devpub).is_err());
    vault.register_license(&lic, &public).unwrap();
    assert!(vault.register_license(&lic, &public).is_err());
    let v = integrity::inspect_license(&lic, &public, integrity::now().unwrap()).unwrap();
    let app = router(vault.clone());
    let tail = format!("{}/{}", hex::encode(c.id), hex::encode(v.digest));
    let endpoint = format!("/api/v2/device-licenses/{tail}");
    let challenge = format!("{endpoint}/challenge");
    assert_eq!(
        call(
            &app,
            "GET",
            &format!("/api/v1/licenses/{tail}"),
            &alice,
            vec![]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", &challenge, &bob, vec![]).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, nonce) = call(&app, "POST", &challenge, &alice, vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let t = ProofTranscript {
        online: true,
        server,
        license: c.id,
        digest: v.digest,
        device: id,
        nonce: nonce.as_slice().try_into().unwrap(),
    };
    let proof = signer.sign_proof(&t).unwrap().to_vec();
    let path = format!("{endpoint}/proof/{}", hex::encode(&nonce));
    assert_eq!(
        call(&app, "POST", &path, &bob, proof.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", &path, &alice, proof.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, "POST", &path, &alice, proof.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    // A previous valid proof cannot answer a fresh nonce.
    let (_, nonce2) = call(&app, "POST", &challenge, &alice, vec![]).await;
    assert_ne!(nonce, nonce2);
    let path2 = format!("{endpoint}/proof/{}", hex::encode(&nonce2));
    assert_eq!(
        call(&app, "POST", &path2, &alice, proof).await.0,
        StatusCode::FORBIDDEN
    );
    let valid2 = signer
        .sign_proof(&ProofTranscript {
            nonce: nonce2.as_slice().try_into().unwrap(),
            ..t
        })
        .unwrap()
        .to_vec();
    assert_eq!(
        call(&app, "POST", &path2, &alice, valid2).await.0,
        StatusCode::FORBIDDEN
    );
    // Force expiration through a test-only administrative DB edit, not a production interface.
    let (_, nonce3) = call(&app, "POST", &challenge, &alice, vec![]).await;
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE device_challenges SET expires=0 WHERE nonce=?1",
            [&nonce3],
        )
        .unwrap();
    let valid3 = signer
        .sign_proof(&ProofTranscript {
            nonce: nonce3.as_slice().try_into().unwrap(),
            ..t
        })
        .unwrap()
        .to_vec();
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("{endpoint}/proof/{}", hex::encode(nonce3)),
            &alice,
            valid3
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for _ in 0..8 {
        assert_eq!(
            call(&app, "POST", &challenge, &alice, vec![]).await.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&app, "POST", &challenge, &alice, vec![]).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    vault.revoke_device(id).unwrap();
    assert_eq!(
        call(&app, "POST", &challenge, &alice, vec![]).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(vault.register_device("alice", &devpub).is_err());
    drop(app);
    drop(vault);
    let vault = Arc::new(Vault::open(&db, &kek).unwrap());
    let app = router(vault.clone());
    assert_eq!(
        call(&app, "POST", &challenge, &alice, vec![]).await.0,
        StatusCode::FORBIDDEN
    );
    vault.revoke_license(c.id).unwrap();
    assert_eq!(vault.list_devices().unwrap()[0].2, true);
}
