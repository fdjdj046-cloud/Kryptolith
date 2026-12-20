use super::*;
#[path = "../../../tests/support/mutations.rs"]
mod mutations;

#[test]
fn canonical_manifest_mutations() {
    let m = Manifest {
        schema: 1,
        product: "kryptolith".into(),
        target: "client-linux-x86_64".into(),
        version: "1.0.0".into(),
        sequence: 10,
        issued: 1,
        expires: 100,
        files: vec![Entry {
            name: "fixture.bin".into(),
            bytes: 42,
            sha256: "1".repeat(64),
        }],
    };
    let seed = encode(&m).unwrap();
    let n = mutations::exercise(&seed, 8192, |b| {
        if let Ok(m) = decode_manifest(b) {
            assert_eq!(encode(&m).unwrap(), b);
        }
    });
    assert!(decode_manifest(&vec![b' '; MAX_MANIFEST + 1]).is_err());
    assert!(decode_manifest(&vec![b'['; MAX_MANIFEST]).is_err());
    for name in ["../bad", "con.exe", "C:\\bad", "a/b", "foo.", "A", "a\0"] {
        let mut m = m.clone();
        m.files[0].name = name.into();
        assert!(encode(&m).is_err());
    }
    println!("manifest mutation cases: {n}");
}
