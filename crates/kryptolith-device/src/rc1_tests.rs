use super::*;
#[path = "../../../tests/support/mutations.rs"]
mod mutations;
#[test]
fn device_document_mutations() {
    let mut p256 = [42; 65];
    p256[0] = 4;
    let mut total = 0;
    for p in [DevicePublic::Ed25519([6; 32]), DevicePublic::P256(p256)] {
        total += mutations::exercise(&p.encode(), 4096, |b| {
            if let Ok(decoded) = DevicePublic::decode(b) {
                assert_eq!(decoded.encode(), b);
            }
        });
    }
    println!("device document mutation cases: {total}");
}
