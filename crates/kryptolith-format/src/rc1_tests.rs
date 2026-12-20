use super::*;
#[path = "../../../tests/support/mutations.rs"]
mod mutations;

#[test]
fn offline_and_managed_header_mutations() {
    let h = Header::new([1; 16], [2; 24], [3; 16], [4; 24]);
    let n1 = mutations::exercise(h.as_bytes(), 4096, |b| {
        if let Ok(p) = Header::read(b) {
            assert_eq!(p.as_bytes().as_slice(), &b[..HEADER_LEN]);
            assert!(ManagedHeader::read(b).is_err());
        }
    });
    let h = ManagedHeader::new([1; 16], [2; 24], [3; 16]);
    let n2 = mutations::exercise(h.as_bytes(), 4096, |b| {
        if let Ok(p) = ManagedHeader::read(b) {
            assert_eq!(p.as_bytes().as_slice(), &b[..MANAGED_HEADER_LEN]);
            assert!(Header::read(b).is_err());
        }
    });
    println!("header mutation cases: {}", n1 + n2);
}

#[test]
fn metadata_and_bounded_frames_mutations() {
    let seed = Metadata {
        original_name: "test-образец.bin".into(),
        original_size: 71,
    }
    .encode()
    .unwrap();
    let n1 = mutations::exercise(&seed, 4096, |b| {
        if let Ok(m) = Metadata::decode(b) {
            assert_eq!(m.encode().unwrap(), b);
        }
    });
    let mut seed = Vec::new();
    write_frame(&mut seed, &[18; 64]).unwrap();
    let n2 = mutations::exercise(&seed, 4096, |b| {
        let mut reader = b;
        if let Ok(frame) = read_frame(&mut reader, 4096) {
            assert!((STREAM_OVERHEAD..=4096 + STREAM_OVERHEAD).contains(&frame.len()));
            let mut encoded = Vec::new();
            write_frame(&mut encoded, &frame).unwrap();
            assert_eq!(encoded, b[..b.len() - reader.len()]);
        }
    });
    for limit in [0, 1, CHUNK_SIZE, CHUNK_SIZE + 1, usize::MAX] {
        assert!(read_frame(&u32::MAX.to_le_bytes()[..], limit).is_err());
    }
    println!("metadata and frame mutation cases: {}", n1 + n2);
}
