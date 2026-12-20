use super::*;
#[path = "../../../tests/support/mutations.rs"]
mod mutations;

#[test]
fn envelope_header_mutations_no_device_invocation() {
    // Metadata decoder only; never loads a provider or sends firmware commands.
    let p = tempfile::tempdir().unwrap();
    let path = p.path().join("public-test-envelope");
    let binding = Binding {
        kind: Kind::Pkcs11,
        fingerprint: [23; 32],
    };
    let root = crypto::Key::generate().unwrap();
    let mut seed = header(binding, &root, 256).unwrap();
    seed.extend([0u8; 256]);
    let n = mutations::exercise(&seed, 4096, |b| {
        fs::write(&path, b).unwrap();
        if let Ok(actual) = envelope_binding(&path) {
            assert_eq!(actual.kind.code(), b[8]);
            assert_eq!(actual.fingerprint.as_slice(), &b[12..44]);
            assert_eq!(
                b.len(),
                HEADER + u16::from_le_bytes(b[10..12].try_into().unwrap()) as usize
            );
        }
    });
    println!("hardware envelope metadata mutation cases: {n}");
}
