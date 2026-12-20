# Kryptolith 1.0.0 — Verification report

## Release gate

The RC1 evidence below is historical; it does not certify the revised dependency set. For the 1.0.0 source, review the [GitHub Actions runs](https://github.com/fdjdj046-cloud/Kryptolith/actions) for the exact release commit. Publication is conditioned on successful Windows/Linux unit tests and release builds, Linux integration smoke tests, same-host reproducibility comparison, and RustSec audit. Physical hardware, Windows GUI and independent review remain outstanding.


### Executed locally against 1.0.0

| Check | Result |
|---|---|
| cargo fmt --all -- --check | PASS |
| cargo test --locked --offline --workspace -- --nocapture | 40 passed, 0 failed |
| Deterministic parser mutation corpus | 65,548 cases |
| CycloneDX lockfile inventory / exact repeat check | PASS, 221 components |
| Cargo archive checksum verification | 208/208 registry packages matched, 0 missing |

Dependencies updated to libsodium-sys-stable 1.24.8, zip 9.10.0, rusqlite 0.41.1, libsqlite3-sys 0.39.1 and zeroize 1.9.2; rustls-pemfile replaced with rustls-pki-types 1.16.0. These version changes address the reported RC1 audit failures but do not by themselves establish current advisory status; that is checked by CI.

---

# Kryptolith 1.0.0-rc.1 — Verification report
Date: 2026-12-20. Experimental release candidate, not an independent security audit.

## Environment

Linux x86_64; Rust 1.100.1 (20ddd0171), Cargo 1.100.1, GCC Debian 14.2.0-19,
Python 3.12.16, Qt 6.10.2 via PySide6 Essentials, OpenSSL and p11-kit C header.
Locked dependencies and offline Cargo builds. Real local TLS tests use
disposable CA, credentials, data and software RSA fixture; no real TPM or HSM.

## Executed on RC1 source

| Check | Result |
|---|---|
| cargo fmt --all -- --check | PASS |
| cargo test --locked --offline --workspace -- --nocapture (Debug) | 40 passed, 0 failed |
| Seeded corpus of parser mutations | 65,548 inputs, all checks passed |
| SQLite startup detection (truncated DB, orphan relation, symlink) | PASS |
| Encrypted backup truncation, alteration, trailing byte and no destination on error | PASS |
| Malformed authorization headers, IDs, proof lengths; no object created | PASS |
| Fixed Argon2id known-answer vector, existing formats and regression tests | PASS |
| Two independent clean cargo build --locked --offline --release --workspace | PASS |
| Client Release payload comparison | 13/13 identical SHA-256 + sizes |
| Server Release payload comparison | 3/3 identical SHA-256 + sizes |
| tests/managed_smoke.py | PASS (Release; live TLS, CLI, SDK C, roles, licenses, devices, KMS/restore) |
| tests/studio_smoke.py | PASS (Release; native Qt, TLS, prior regressions) |
| tests/update_smoke.py | PASS (Release; real CLI/Qt verification, staging, no execution) |
| tests/hardware_smoke.py | PASS (Release; native C ABI, OpenSSL fixture, live TLS, migration and recovery) |
| CycloneDX-form lockfile inventory generation / exact repeat check | PASS, 218 components |
| Cargo registry archive checksums | 205/205 registry archives matched Cargo.lock; 0 missing |
| Clippy | Not run: component unavailable locally |
| RustSec cargo-audit | Not run locally: tool/database unavailable offline; CI job configured |
| Windows clean build / reproducibility | CI recipe configured, unverified locally |
| Physical hardware test / coverage-guided fuzzing / independent audit | Not performed |

40 Rust tests = 31 previous + 9 RC1 tests. Each parser mutation suite checks
structural limits, rejection or exact round-trip encoding, not cryptographic
authenticity of arbitrary syntactically valid objects. No hardware provider
is invoked by the parser mutation corpus. Counts: headers 10,191;
metadata/frame bounds 9,111; license claims 19,536; device documents 9,237;
hardware envelope public metadata 7,089; release manifest 10,384. Total 65,548.
These are finite seeded mutation tests, not libFuzzer/AFL coverage or a proof
of absence of vulnerabilities.

Two clean optimized builds used separate initially empty target directories,
same workspace and fixed source date, different Cargo job counts (6 and 4).
The tests of Release executables ran on the first independent build.
Exact hashes are in [reproducibility-v1.0-rc1.json](docs/reproducibility-v1.0-rc1.json).
Source-only docs and build workflow changes after compilation do not affect
the Rust binaries. PySide code used by the integration tests is from final RC1.

The inventory includes 217 lockfile packages (12 local and 205 registry)
and the directly pinned Qt package. Not a complete native/transitive Python
or binary SBOM; checksums verify cached registry archives against the locked
digests, not absence of dependency vulnerabilities. CI advisory and Windows
results are not yet evidence at time of publication.

## Limitations

This RC remains a lab tool, loopback-only Managed, with explicit single-file
operations and no automatic execution or original deletion; retain independent
copies. Argon2 work-memory wiping and removal of a redundant plaintext
buffer improve cleanup but cannot guarantee removal of all copies. SQLite
quick_check/foreign_key_check are structural checks, not cryptographic
authorization-table authentication, tamper-proof storage or rollback prevention.
Host privilege, compromised tools/modules/verifier, filesystem races, hard
crashes, performance at limits and memory extraction remain outside verified
scope. Root encryption is at rest; server and authorized clients can obtain
keys. No physical TPM/HSM testing or Windows hardware backend. TPM empty auth
only; no PCR binding. Old secrets are not erased by root rebinding, and
recovery restores historical state. Recovery shares use 2-of-2 XOR.
Signed update version format remains numeric; RC1 is not promoted as stable
1.0.0. See SECURITY.md and [threat model](docs/threat-model-v1.0-rc1.md).

No compiled binaries, real passwords/tokens, CA/device keys, recovery files,
vaults or test artifacts are in this source publication.
