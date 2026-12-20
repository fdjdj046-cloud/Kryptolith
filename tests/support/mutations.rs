//! Deterministic parser mutation corpus. Public synthetic data only.
//! No external files, networking, KDF or provider invocation in this harness.
pub fn exercise(seed: &[u8], random_cases: usize, mut check: impl FnMut(&[u8])) -> usize {
    let mut count = 0;
    let mut run = |data: &[u8]| {
        check(data);
        count += 1;
    };
    run(seed);
    for n in 0..seed.len() {
        run(&seed[..n]);
    }
    for i in 0..seed.len() {
        let mut b = seed.to_vec();
        for bit in 0..8 {
            b[i] ^= 1 << bit;
            run(&b);
            b[i] ^= 1 << bit;
        }
    }
    for suffix in [b"\0".as_slice(), b"\xff", b"\0\0\0\0", b"trailing"] {
        let mut b = seed.to_vec();
        b.extend(suffix);
        run(&b);
    }
    let mut state = 0x4b4c545f524331u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..random_cases {
        if i % 2 == 0 && !seed.is_empty() {
            let mut b = seed.to_vec();
            for _ in 0..1 + next() as usize % 8 {
                let pos = next() as usize % b.len();
                b[pos] = next() as u8;
            }
            run(&b);
        } else {
            let mut b = vec![0; next() as usize % 512];
            for v in &mut b {
                *v = next() as u8;
            }
            run(&b);
        }
    }
    count
}
