use kryptolith_core::{decrypt_file, encrypt_file};
use kryptolith_format::{CHUNK_SIZE, HEADER_LEN};
use std::fs;

const PASSWORD: &[u8] = b"test-only long passphrase, not a real secret";

#[test]
fn round_trip_empty_binary_and_chunk_boundary() {
    let dir = tempfile::tempdir().unwrap();
    // Includes an arbitrary binary payload, exactly one chunk and a multi-chunk file.
    for size in [0, 257, CHUNK_SIZE, 2 * CHUNK_SIZE + 31] {
        let input = dir.path().join(format!("sample-{size}.bin"));
        let encrypted = dir.path().join(format!("sample-{size}.krypt"));
        let output = dir.path().join(format!("restored-{size}.bin"));
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        fs::write(&input, &data).unwrap();
        assert_eq!(
            encrypt_file(&input, &encrypted, PASSWORD).unwrap(),
            size as u64
        );
        assert_eq!(
            decrypt_file(&encrypted, &output, PASSWORD).unwrap(),
            size as u64
        );
        assert_eq!(fs::read(&output).unwrap(), data);
        assert_eq!(fs::read(&input).unwrap(), data);
    }
}

#[test]
fn rejects_damage_wrong_password_and_existing_destination() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("source.bin");
    let enc = dir.path().join("protected.krypt");
    let dest = dir.path().join("restored.bin");
    let corrupt = dir.path().join("corrupt.krypt");
    let data = vec![0xA6; CHUNK_SIZE + 21];
    fs::write(&input, &data).unwrap();
    encrypt_file(&input, &enc, PASSWORD).unwrap();
    let bytes = fs::read(&enc).unwrap();

    assert!(decrypt_file(&enc, &dest, b"wrong password").is_err());
    assert!(!dest.exists());

    // Header (salt or nonce), metadata ciphertext, data ciphertext, missing FINAL,
    // a duplicate frame and an extra byte after FINAL.
    let mut cases = Vec::new();
    for offset in [10, 59, HEADER_LEN + 10, HEADER_LEN + 65, bytes.len() - 3] {
        let mut modified = bytes.clone();
        modified[offset] ^= 0x80;
        cases.push(modified);
    }
    cases.push(bytes[..bytes.len() - 21].to_vec()); // final frame size prefix + overhead
    let mut tail = bytes.clone();
    tail.push(0x55);
    cases.push(tail);
    let frame_length =
        u32::from_le_bytes(bytes[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()) as usize;
    let end = HEADER_LEN + 4 + frame_length;
    let mut duplicated = bytes[..end].to_vec();
    duplicated.extend_from_slice(&bytes[HEADER_LEN..]);
    cases.push(duplicated);
    let mut huge = bytes.clone();
    huge[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    cases.push(huge);

    for case in cases {
        fs::write(&corrupt, case).unwrap();
        assert!(decrypt_file(&corrupt, &dest, PASSWORD).is_err());
        assert!(!dest.exists());
        assert!(fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".kryptolith-")));
    }

    fs::write(&dest, b"preserve me").unwrap();
    assert!(decrypt_file(&enc, &dest, PASSWORD).is_err());
    assert!(encrypt_file(&input, &dest, PASSWORD).is_err());
    assert!(encrypt_file(&input, &input, PASSWORD).is_err());
    assert_eq!(fs::read(&dest).unwrap(), b"preserve me");
    assert_eq!(fs::read(&input).unwrap(), data);
    assert_eq!(fs::read(&enc).unwrap(), bytes);
}

#[test]
fn rejects_directory_and_symlink_on_unix() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output.krypt");
    assert!(encrypt_file(dir.path(), &output, PASSWORD).is_err());
    assert!(!output.exists());
    #[cfg(unix)]
    {
        let target = dir.path().join("original");
        fs::write(&target, b"unchanged").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(encrypt_file(&link, &output, PASSWORD).is_err());
        assert!(encrypt_file(&target, &link, PASSWORD).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
    }
}
