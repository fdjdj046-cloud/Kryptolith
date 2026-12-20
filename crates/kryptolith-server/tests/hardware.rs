use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use kryptolith_crypto as crypto;
use kryptolith_hwroot::{recovery_password, Binding, Kind, RecoveryPair, RootProtector};
use kryptolith_kms::{Role, Status};
use kryptolith_server::{
    backup_quorum, backup_vault_source, initialize, initialize_source, protect_existing,
    provision_source, restore_quorum, restore_vault, restore_vault_hardware, router, RootSource,
    Vault,
};
use std::sync::Arc;
use tower::ServiceExt;
use zeroize::Zeroizing;
// Test-only authenticated stand-in. Not a real TPM/HSM and never usable via CLI.
struct Fake {
    binding: Binding,
    key: crypto::Key,
}
impl Fake {
    fn new(id: u8) -> Self {
        Self {
            binding: Binding {
                kind: Kind::Pkcs11,
                fingerprint: [id; 32],
            },
            key: crypto::Key::generate().unwrap(),
        }
    }
}
impl RootProtector for Fake {
    fn binding(&self) -> Binding {
        self.binding
    }
    fn wrap(&self, p: &[u8; 64]) -> kryptolith_hwroot::Result<Vec<u8>> {
        let (mut stream, header) = crypto::EncryptStream::new(&self.key)?;
        let mut b = header.to_vec();
        b.extend(stream.push(p, &self.binding.fingerprint, crypto::Tag::Message)?);
        b.extend(stream.push(&[], &self.binding.fingerprint, crypto::Tag::Final)?);
        b.resize(256, 0);
        Ok(b)
    }
    fn unwrap(&self, c: &[u8]) -> kryptolith_hwroot::Result<Zeroizing<Vec<u8>>> {
        if c.len() != 256 || c[122..].iter().any(|b| *b != 0) {
            return Err("Invalid synthetic fixture".into());
        }
        let mut d = crypto::DecryptStream::new(&self.key, c[..24].try_into()?)?;
        let (p, t) = d.pull(&c[24..105], &self.binding.fingerprint)?;
        if t != crypto::Tag::Message
            || d.pull(&c[105..122], &self.binding.fingerprint)?.1 != crypto::Tag::Final
        {
            return Err("Invalid synthetic tag".into());
        }
        Ok(p)
    }
}
async fn call(app: &Router, method: &str, path: &str, token: &str) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}
#[tokio::test]
async fn hardware_binding_no_fallback_and_recovery_to_new_provider() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.sqlite");
    let raw = dir.path().join("vault.key");
    let envelope = dir.path().join("vault.kroot");
    initialize(&db, &raw).unwrap();
    let user = kryptolith_server::provision(&db, &raw, "alice", false).unwrap();
    let vault = Arc::new(Vault::open(&db, &raw).unwrap());
    let operator = vault.kms_admin_add("operator", Role::Operator).unwrap();
    let app = router(vault.clone());
    let path = "/api/v1/containers/44444444444444444444444444444444";
    let (status, dek) = call(&app, "POST", path, &user).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dek.len(), 32);
    assert_eq!(
        call(&app, "POST", &format!("{path}/commit"), &user).await.0,
        StatusCode::NO_CONTENT
    );
    drop(app);
    drop(vault);
    let fake = Fake::new(1);
    let wrong = Fake::new(2);
    let old_raw = std::fs::read(&raw).unwrap();
    protect_existing(&db, &raw, &envelope, &fake).unwrap();
    assert_eq!(std::fs::read(&raw).unwrap(), old_raw);
    assert!(Vault::open(&db, &raw).is_err());
    assert!(Vault::open(&db, &envelope).is_err());
    let source = RootSource::Hardware {
        envelope: &envelope,
        protector: &fake,
    };
    assert!(Vault::open_source(
        &db,
        &RootSource::Hardware {
            envelope: &envelope,
            protector: &wrong
        }
    )
    .is_err());
    let app = router(Arc::new(Vault::open_source(&db, &source).unwrap()));
    assert_eq!(
        call(&app, "POST", &format!("{path}/key-access"), &user)
            .await
            .1,
        dek
    );
    let data: Status =
        serde_json::from_slice(&call(&app, "GET", "/api/v3/kms/status", &operator).await.1)
            .unwrap();
    assert_eq!(data.root_protection.unwrap().provider, "pkcs11");
    assert_eq!(
        call(&app, "POST", "/api/v3/kms/rotate/1", &operator)
            .await
            .0,
        StatusCode::OK
    );
    let pw = b"synthetic hardware backup test";
    let backup = dir.path().join("snapshot.kbackup");
    assert!(kryptolith_server::backup_vault(&db, &raw, &backup, pw).is_err());
    backup_vault_source(&db, &source, &backup, pw).unwrap();
    let recovered = dir.path().join("recovered");
    assert!(restore_vault(&backup, &recovered, pw).is_err());
    assert!(!recovered.exists());
    restore_vault_hardware(&backup, &recovered, pw, &wrong).unwrap();
    let recovered_db = recovered.join("vault.sqlite");
    let recovered_envelope = recovered.join("vault.kroot");
    assert!(!recovered.join("vault.key").exists());
    let current = RootSource::Hardware {
        envelope: &recovered_envelope,
        protector: &wrong,
    };
    assert!(Vault::open_source(
        &recovered_db,
        &RootSource::Hardware {
            envelope: &envelope,
            protector: &fake
        }
    )
    .is_err());
    let app2 = router(Arc::new(
        Vault::open_source(&recovered_db, &current).unwrap(),
    ));
    assert_eq!(
        call(&app2, "POST", &format!("{path}/key-access"), &user)
            .await
            .1,
        dek
    );
    assert_eq!(
        call(&app2, "POST", "/api/v3/kms/rotate/2", &operator)
            .await
            .0,
        StatusCode::OK
    );
    let data: Status =
        serde_json::from_slice(&call(&app2, "GET", "/api/v3/kms/status", &operator).await.1)
            .unwrap();
    assert_eq!(
        data.root_protection.unwrap().fingerprint,
        Some(hex::encode(wrong.binding.fingerprint))
    );
    assert!(restore_vault_hardware(&backup, &recovered, pw, &wrong).is_err());
}
#[tokio::test]
async fn hardware_new_vault_and_two_custodian_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("vault.kroot");
    let db = dir.path().join("vault.sqlite");
    let fake = Fake::new(3);
    let new = Fake::new(4);
    let source = RootSource::Hardware {
        envelope: &key,
        protector: &fake,
    };
    initialize_source(&db, &source).unwrap();
    let user = provision_source(&db, &source, "alice", false).unwrap();
    let app = router(Arc::new(Vault::open_source(&db, &source).unwrap()));
    let path = "/api/v1/containers/55555555555555555555555555555555";
    let (_, dek) = call(&app, "POST", path, &user).await;
    assert_eq!(dek.len(), 32);
    let backup = dir.path().join("quorum.kbackup");
    let a = dir.path().join("a.kshare");
    let b = dir.path().join("b.kshare");
    backup_quorum(&db, &source, &backup, &a, &b).unwrap();
    assert!(backup_quorum(&db, &source, &backup, &a, &b).is_err());
    let recovery = dir.path().join("restore");
    assert!(restore_quorum(&backup, &recovery, &a, &a, Some(&new)).is_err());
    assert!(!recovery.exists());
    let other = RecoveryPair::generate().unwrap();
    let c = dir.path().join("c.kshare");
    let d = dir.path().join("d.kshare");
    other.write(&c, &d).unwrap();
    assert!(restore_quorum(&backup, &recovery, &a, &d, Some(&new)).is_err());
    let changed = dir.path().join("bad.kshare");
    let mut bytes = std::fs::read(&b).unwrap();
    bytes[56] ^= 1;
    std::fs::write(&changed, bytes).unwrap();
    assert!(restore_quorum(&backup, &recovery, &a, &changed, Some(&new)).is_err());
    assert!(restore_quorum(&backup, &recovery, &a, &b, None).is_err());
    assert!(!recovery.exists());
    restore_quorum(&backup, &recovery, &b, &a, Some(&new)).unwrap();
    let app2 = router(Arc::new(
        Vault::open_source(
            &recovery.join("vault.sqlite"),
            &RootSource::Hardware {
                envelope: &recovery.join("vault.kroot"),
                protector: &new,
            },
        )
        .unwrap(),
    ));
    assert_eq!(
        call(&app2, "POST", &format!("{path}/key-access"), &user)
            .await
            .1,
        dek
    );
    assert!(!recovery.join("vault.key").exists());
}
#[test]
fn envelope_strict_tamper_no_overwrite_and_recovery_share_pair() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("root.kroot");
    let root = crypto::Key::generate().unwrap();
    let fake = Fake::new(9);
    let same_id_wrong_key = Fake::new(9);
    kryptolith_hwroot::protect(&root, &fake, &out).unwrap();
    assert_eq!(
        kryptolith_hwroot::unlock(&out, &fake)
            .unwrap()
            .secret_bytes(),
        root.secret_bytes()
    );
    assert!(kryptolith_hwroot::unlock(&out, &same_id_wrong_key).is_err());
    let before = std::fs::read(&out).unwrap();
    assert!(!before.windows(32).any(|w| w == root.secret_bytes()));
    assert!(kryptolith_hwroot::protect(&root, &fake, &out).is_err());
    assert_eq!(before, std::fs::read(&out).unwrap());
    for idx in [8, 9, 10, 12, 44, 76, 331] {
        let mut bytes = before.clone();
        bytes[idx] ^= 1;
        let p = dir.path().join(format!("changed-{idx}"));
        std::fs::write(&p, bytes).unwrap();
        assert!(kryptolith_hwroot::unlock(&p, &fake).is_err())
    }
    let a = dir.path().join("a.kshare");
    let b = dir.path().join("b.kshare");
    let pair = RecoveryPair::generate().unwrap();
    pair.write(&a, &b).unwrap();
    assert_eq!(
        recovery_password(&a, &b).unwrap().as_bytes(),
        pair.password()
    );
    assert_eq!(
        recovery_password(&b, &a).unwrap().as_bytes(),
        pair.password()
    );
    assert!(recovery_password(&a, &a).is_err());
    assert!(pair.write(&a, &b).is_err());
}
