use kryptolith_update as u;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
const PW: &[u8] = b"public synthetic release test only";
struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    payload: PathBuf,
    state: PathBuf,
    manifest: PathBuf,
    keys: Vec<PathBuf>,
    pubs: Vec<PathBuf>,
    target: String,
    at: u64,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_owned();
        let payload = root.join("package");
        fs::create_dir(&payload).unwrap();
        fs::write(
            payload.join("kryptolith"),
            b"synthetic release bytes - never executed",
        )
        .unwrap();
        fs::write(payload.join("version.txt"), b"0.9.0").unwrap();
        let state = root.join("state.sqlite");
        let manifest = root.join("release.kmanifest");
        let target = u::target_for("client").unwrap();
        let at = kryptolith_integrity::now().unwrap();
        let mut keys = vec![];
        let mut pubs = vec![];
        for i in 0..3 {
            let key = root.join(format!("{i}.krelkey"));
            let public = root.join(format!("{i}.krelpub"));
            u::keygen(&key, PW).unwrap();
            let fp = u::export_public(&key, &public, PW).unwrap();
            assert_eq!(fp, u::public_fingerprint(&public).unwrap());
            keys.push(key);
            pubs.push(public);
        }
        let status = u::init(&state, &target, "0.8.0", 8, &pubs).unwrap();
        assert_eq!(status.threshold, 2);
        assert_eq!(status.sequence, 8);
        u::prepare(&payload, &manifest, &target, "0.9.0", 9, at - 10, at + 3600).unwrap();
        Self {
            _temp: temp,
            root,
            payload,
            state,
            manifest,
            keys,
            pubs,
            target,
            at,
        }
    }
    fn sigs(&self, manifest: &Path, label: &str) -> Vec<PathBuf> {
        let mut sigs = vec![];
        for i in 0..2 {
            let s = self.root.join(format!("{label}-{i}.krsig"));
            u::sign(manifest, &self.payload, &self.keys[i], &s, PW).unwrap();
            sigs.push(s);
        }
        sigs
    }
}
#[test]
fn threshold_and_byte_exact_manifest_with_key_separation() {
    let f = Fixture::new();
    let sigs = f.sigs(&f.manifest, "valid");
    let r = u::check(&f.state, &f.manifest, &f.payload, &sigs).unwrap();
    assert_eq!(r.valid_signatures, 2);
    assert_eq!(r.sequence, 9);
    assert_eq!(
        r.manifest_sha256,
        hex::encode(Sha256::digest(fs::read(&f.manifest).unwrap()))
    );
    assert!(u::check(&f.state, &f.manifest, &f.payload, &sigs[..1]).is_err());
    assert!(u::check(
        &f.state,
        &f.manifest,
        &f.payload,
        &[sigs[0].clone(), sigs[0].clone()]
    )
    .is_err());
    let unknown = f.root.join("unknown.krelkey");
    let unknown_pub = f.root.join("unknown.krelpub");
    let unknown_sig = f.root.join("unknown.krsig");
    u::keygen(&unknown, PW).unwrap();
    u::export_public(&unknown, &unknown_pub, PW).unwrap();
    u::sign(&f.manifest, &f.payload, &unknown, &unknown_sig, PW).unwrap();
    assert!(u::check(
        &f.state,
        &f.manifest,
        &f.payload,
        &[sigs[0].clone(), unknown_sig]
    )
    .is_err());
    let third = f.root.join("third.krsig");
    u::sign(&f.manifest, &f.payload, &f.keys[2], &third, PW).unwrap();
    let mut three = sigs.clone();
    three.push(third);
    assert_eq!(
        u::check(&f.state, &f.manifest, &f.payload, &three)
            .unwrap()
            .valid_signatures,
        3
    );
    let tamper = f.root.join("tamper.krsig");
    let mut bad = fs::read(&sigs[1]).unwrap();
    bad[103] ^= 1;
    fs::write(&tamper, bad).unwrap();
    assert!(u::check(
        &f.state,
        &f.manifest,
        &f.payload,
        &[sigs[0].clone(), tamper]
    )
    .is_err());
    let duplicate = f.root.join("duplicate.sqlite");
    assert!(u::init(
        &duplicate,
        &f.target,
        "0.8.0",
        8,
        &[f.pubs[0].clone(), f.pubs[0].clone(), f.pubs[2].clone()]
    )
    .is_err());
    assert!(!duplicate.exists());
    assert!(u::init(&f.state, &f.target, "0.0.0", 0, &f.pubs).is_err());
    let previous = f.root.join("other-signer.kkey");
    kryptolith_integrity::generate_key(&previous, PW).unwrap();
    assert!(u::sign(
        &f.manifest,
        &f.payload,
        &previous,
        &f.root.join("other.krsig"),
        PW
    )
    .is_err());
    assert!(u::export_public(
        &f.keys[0],
        &f.root.join("wrong.krelpub"),
        b"incorrect password"
    )
    .is_err());
    let same = f.root.join("repro.kmanifest");
    u::prepare(
        &f.payload,
        &same,
        &f.target,
        "0.9.0",
        9,
        f.at - 10,
        f.at + 3600,
    )
    .unwrap();
    assert_eq!(fs::read(&same).unwrap(), fs::read(&f.manifest).unwrap());
    let canonical = fs::read(&f.manifest).unwrap();
    let changed = f.root.join("changed.kmanifest");
    let mut whitespace = canonical.clone();
    whitespace.push(b'\n');
    fs::write(&changed, whitespace).unwrap();
    assert!(u::check(&f.state, &changed, &f.payload, &sigs).is_err());
    fs::write(
        &changed,
        String::from_utf8(canonical)
            .unwrap()
            .replace("0.9.0", "0.9.1"),
    )
    .unwrap();
    assert!(u::check(&f.state, &changed, &f.payload, &sigs).is_err());
}
#[test]
fn staging_exact_bytes_no_overwrite_rollback_restart_and_tamper() {
    let f = Fixture::new();
    let sigs = f.sigs(&f.manifest, "valid");
    let destination = f.root.join("staged");
    assert_eq!(
        u::check(&f.state, &f.manifest, &f.payload, &sigs)
            .unwrap()
            .action,
        "verified"
    );
    assert_eq!(u::status(&f.state).unwrap().sequence, 8);
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("keep"), b"original").unwrap();
    assert!(u::stage(&f.state, &f.manifest, &f.payload, &sigs, &destination).is_err());
    assert_eq!(fs::read(destination.join("keep")).unwrap(), b"original");
    assert_eq!(u::status(&f.state).unwrap().sequence, 8);
    let new = f.root.join("new");
    fs::write(f.payload.join("version.txt"), b"0.0.0").unwrap();
    assert!(u::stage(&f.state, &f.manifest, &f.payload, &sigs, &new).is_err());
    assert!(!new.exists());
    fs::write(f.payload.join("version.txt"), b"0.9.0").unwrap();
    // Inject a state-write failure after complete copying, in a disposable test DB.
    // The failed new output directory must never become the accepted release.
    let reject = rusqlite::Connection::open(&f.state).unwrap();
    reject.execute_batch("CREATE TRIGGER reject_acceptance BEFORE UPDATE ON state BEGIN SELECT RAISE(ABORT,'synthetic commit failure'); END;").unwrap();
    let partial = f.root.join("unaccepted");
    assert!(u::stage(&f.state, &f.manifest, &f.payload, &sigs, &partial).is_err());
    assert!(partial.exists());
    assert_eq!(u::status(&f.state).unwrap().sequence, 8);
    assert!(u::verify_staged(&f.state, &partial).is_err());
    reject
        .execute_batch("DROP TRIGGER reject_acceptance")
        .unwrap();
    drop(reject);
    let r = u::stage(&f.state, &f.manifest, &f.payload, &sigs, &new).unwrap();
    assert_eq!(r.action, "staged");
    assert_eq!(
        fs::read(new.join("payload/kryptolith")).unwrap(),
        fs::read(f.payload.join("kryptolith")).unwrap()
    );
    assert_eq!(
        u::status(&f.state).unwrap().manifest_sha256,
        Some(r.manifest_sha256)
    );
    assert_eq!(
        u::verify_staged(&f.state, &new).unwrap().action,
        "current-verified"
    );
    assert!(u::stage(
        &f.state,
        &f.manifest,
        &f.payload,
        &sigs,
        &f.root.join("replay")
    )
    .is_err());
    fs::write(new.join("payload/kryptolith"), b"tamper").unwrap();
    assert!(u::verify_staged(&f.state, &new).is_err());
    let next = f.root.join("next.kmanifest");
    u::prepare(
        &f.payload,
        &next,
        &f.target,
        "0.10.0",
        9,
        f.at - 10,
        f.at + 3600,
    )
    .unwrap();
    assert!(u::check(&f.state, &next, &f.payload, &f.sigs(&next, "equal-seq")).is_err());
    let older = f.root.join("older.kmanifest");
    u::prepare(
        &f.payload,
        &older,
        &f.target,
        "0.8.5",
        10,
        f.at - 10,
        f.at + 3600,
    )
    .unwrap();
    assert!(u::check(&f.state, &older, &f.payload, &f.sigs(&older, "old-version")).is_err());
    let next = f.root.join("next2.kmanifest");
    u::prepare(
        &f.payload,
        &next,
        &f.target,
        "0.10.0",
        10,
        f.at - 10,
        f.at + 3600,
    )
    .unwrap();
    let sigs = f.sigs(&next, "next");
    let db = rusqlite::Connection::open(&f.state).unwrap();
    db.execute(
        "UPDATE state SET accepted=?1",
        [i64::try_from(f.at + 300).unwrap()],
    )
    .unwrap();
    assert!(u::check(&f.state, &next, &f.payload, &sigs).is_err());
    db.execute(
        "UPDATE state SET accepted=?1",
        [i64::try_from(f.at).unwrap()],
    )
    .unwrap();
    assert_eq!(
        u::stage(
            &f.state,
            &next,
            &f.payload,
            &sigs,
            &f.root.join("next-stage")
        )
        .unwrap()
        .sequence,
        10
    );
    assert!(u::verify_staged(&f.state, &new).is_err());
}
#[test]
fn wrong_target_time_bad_file_set_and_path_rejection() {
    let f = Fixture::new();
    let sigs = f.sigs(&f.manifest, "valid");
    let wrong = f.root.join("wrong-target.kmanifest");
    u::prepare(
        &f.payload,
        &wrong,
        &u::target_for("server").unwrap(),
        "0.9.0",
        9,
        f.at - 10,
        f.at + 3600,
    )
    .unwrap();
    assert!(u::check(&f.state, &wrong, &f.payload, &f.sigs(&wrong, "wrong")).is_err());
    let expired = f.root.join("expired.kmanifest");
    u::prepare(
        &f.payload,
        &expired,
        &f.target,
        "0.9.0",
        9,
        f.at - 300,
        f.at - 100,
    )
    .unwrap();
    assert!(u::sign(
        &expired,
        &f.payload,
        &f.keys[0],
        &f.root.join("expired.krsig"),
        PW
    )
    .is_err());
    assert!(u::check(&f.state, &expired, &f.payload, &sigs).is_err());
    let future = f.root.join("future.kmanifest");
    u::prepare(
        &f.payload,
        &future,
        &f.target,
        "0.9.0",
        9,
        f.at + 300,
        f.at + 3600,
    )
    .unwrap();
    assert!(u::check(&f.state, &future, &f.payload, &sigs).is_err());
    assert!(u::prepare(
        &f.payload,
        &f.root.join("long.kmanifest"),
        &f.target,
        "0.9.0",
        9,
        f.at,
        f.at + 91 * 86400
    )
    .is_err());
    let missing = f.payload.join("version.txt");
    fs::remove_file(&missing).unwrap();
    assert!(u::check(&f.state, &f.manifest, &f.payload, &sigs).is_err());
    fs::write(&missing, b"0.9.0").unwrap();
    let extra = f.payload.join("extra");
    fs::write(&extra, b"x").unwrap();
    assert!(u::check(&f.state, &f.manifest, &f.payload, &sigs).is_err());
    fs::remove_file(extra).unwrap();
    let invalid = f.payload.join("con.txt");
    fs::write(&invalid, b"x").unwrap();
    assert!(u::prepare(
        &f.payload,
        &f.root.join("bad.kmanifest"),
        &f.target,
        "0.9.0",
        9,
        f.at,
        f.at + 3600
    )
    .is_err());
    fs::remove_file(invalid).unwrap();
    #[cfg(unix)]
    {
        let link = f.payload.join("link");
        std::os::unix::fs::symlink(&missing, &link).unwrap();
        assert!(u::check(&f.state, &f.manifest, &f.payload, &sigs).is_err());
        fs::remove_file(link).unwrap();
    }
    let mut m: serde_json::Value = serde_json::from_slice(&fs::read(&f.manifest).unwrap()).unwrap();
    m["files"][0]["name"] = "../outside".into();
    let forged = f.root.join("path.kmanifest");
    fs::write(&forged, serde_json::to_vec(&m).unwrap()).unwrap();
    assert!(u::stage(
        &f.state,
        &forged,
        &f.payload,
        &sigs,
        &f.root.join("path-stage")
    )
    .is_err());
    assert!(!f.root.join("outside").exists());
    assert_eq!(u::status(&f.state).unwrap().sequence, 8);
}
#[test]
fn concurrent_acceptance_only_one_wins() {
    let f = Fixture::new();
    let sigs = f.sigs(&f.manifest, "valid");
    let state = f.state.clone();
    let manifest = f.manifest.clone();
    let payload = f.payload.clone();
    let sigs2 = sigs.clone();
    let out1 = f.root.join("stage1");
    let out2 = f.root.join("stage2");
    let th =
        std::thread::spawn(move || u::stage(&state, &manifest, &payload, &sigs2, &out1).is_ok());
    let second = u::stage(&f.state, &f.manifest, &f.payload, &sigs, &out2).is_ok();
    assert_ne!(th.join().unwrap(), second);
    assert_eq!(u::status(&f.state).unwrap().sequence, 9);
}
