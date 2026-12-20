use super::*;
#[path = "../../../tests/support/mutations.rs"]
mod mutations;

#[test]
fn canonical_license_claim_mutations() {
    let mut total = 0;
    for bound in [false, true] {
        for online in [false, true] {
            let c = Claims {
                id: [7; 16],
                server: if online { [8; 16] } else { [0; 16] },
                issued: 10,
                expires: 20,
                product: "fixture".into(),
                subject: "alice".into(),
                mode: if online { Mode::Online } else { Mode::Offline },
                device: bound.then_some([9; 32]),
            };
            let seed = encode(&c).unwrap();
            total += mutations::exercise(&seed, 4096, |b| {
                if let Ok(claims) = parse(b) {
                    assert_eq!(encode(&claims).unwrap(), b);
                }
            });
        }
    }
    println!("license claims mutation cases: {total}");
}
