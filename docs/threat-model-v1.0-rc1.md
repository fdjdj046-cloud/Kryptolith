# Kryptolith — threat model, 1.0.0

**Status: experimental research release; no production authorization.**
This is an open-source local research tool for voluntary, individually selected
files, not a document DRM guarantee or protection against a hostile host.
Assume algorithms, code, binary formats and all protocol details are public.
Security must rely on secrets and authenticated trust decisions, not obscurity.

## Assets, boundaries, and assumptions

| Asset | Protection / location | Residual risk |
|---|---|---|
| Offline container contents and authenticated original name | Random 256-bit DEK, libsodium XChaCha20-Poly1305 secretstream; independent password-derived KEK with fixed Argon2id profile. Entire container header authenticated | Password guessing, ciphertext length leakage, filenames of outer container and filesystem activity; original plaintext remains |
| Managed file | Same streaming authentication; separate DEK obtained by authorized local TLS 1.3 client | Trusted server, client, authorized operator and previously copied key/plaintext can read it |
| Server vault | Random root, versioned KEK, authenticated DEK wrapping, owner/grant checks, distinct KMS admin roles | Local SQLite/OS admin is trusted; root and active DEKs in memory; DB rollback/authorization-table replacement |
| Root hardware envelope | Explicit TPM 2.0 or PKCS#11 RSA OAEP SHA-256 provider, pinned identity, DB binding | Only at-rest root protection; no attestation, PCR policy or live device presence; malicious native module/host can lie |
| Offline integrity / licenses | Ed25519 signature, authenticated independent public key, explicit claim checks | Signature does not prove program benign; verifier can be modified; local time and public-key bootstrap trusted |
| Device authorization | Challenge/response and domain-separated proof; online state checks | Software device key copyable; device possession does not prove hardware origin |
| Recovery | Authenticated encrypted snapshot; optional 2-of-2 XOR split of random password; separately held shares | Both shares + backup reconstruct recovery secret; lost share loses that backup; restores historical state |
| Release trust | Three independently authenticated signers; two distinct signatures, canonical manifest, exact payload hashes, local monotonic acceptance | Local state rollback/time manipulation, signer compromise, manual deployment errors; no automatic download/execution |

Trust boundary: OS process, dependencies and compiler, chosen paths/directories,
authenticated TLS CA/public signing keys, authorized operator, provider firmware
and module, and local clock are trusted. A privileged or hostile host is outside
the model. The same applies to a malicious or replaced Qt bridge or SDK.

## Attacker capabilities and mitigations

- Attacker may read or alter copied encrypted files and unsigned metadata, replay
  or truncate backup/container frames, substitute or append data, use arbitrary
  parseable metadata. Reject incorrect wrap/header, invalid frames, unexpected
  length, missing FINAL or trailing bytes. Do not publish a destination until
  complete authentication. No authenticated metadata is used as a path.
- Attacker may send malformed or unauthorized requests to the local Managed
  endpoint. Explicit loopback origin, CA/hostname validation, TLS 1.3,
  nonredirect policy, bounded responses/proof payloads, strict IDs and one
  authorization header, distinct owner/grant and admin checks. Request replay
  protection for device proof is local state-based. A legitimate principal can
  copy their own key and must not be promised perpetual revocation.
- Attacker may supply a stale, damaged, incorrectly signed or incomplete release
  bundle. Threshold verification, strict canonical schemas and target,
  sequence/version checks, independently authenticated initial trust roots,
  staging and verified staging state; **no** execution.
- Non-malicious file corruption, invalid SQL relations or missing/oversized
  backup are expected error cases. The release checks SQLite quick_check and foreign keys
  during vault open, migration and backup/restore. Key verification/audit
  validation is separate. This does not authenticate arbitrary authorization
  rows nor repair a damaged vault.
- A malicious local process may race filesystem paths or read process memory.
  Existing-file checks, regular-file preflight, private temporary files,
  no-clobber publication reduce accidental loss, not hostile path races.
  Use an exclusive trusted directory and stop other writers before migrations.
  A crash may leave temporary plaintext or partially created destinations;
  no claim of secure deletion, power-loss atomicity across files or protected swap.
- Password/KDF buffers, raw secrets and native stream state are wiped best effort.
  The release explicitly owns and wipes Argon2's 64 MiB block array, avoids a duplicate
  plaintext read buffer, and retains existing zeroize handling. Rust moves,
  compiler/native stack copies, SQLite/TLS/Python/Qt buffers, operating system
  file caches and process dumps are not proven wiped.

## Explicit non-goals

No obfuscation/anti-debugging or other anti-analysis guarantee, stealth, process
injection, executables loaded from encrypted memory, recursive file processing,
silent mass changes, deletion of originals, unattended persistence, remote
deployment, remote access key service, file execution or automated self-update.
Executables are simply bytes in an ordinary container. If decrypted, execution
is outside Kryptolith. No remote attestation, FIPS certification, enterprise
availability, secure clock/rollback counter, forward security for previously
disclosed DEKs, or complete memory isolation is promised.

## Release gate

Before production-grade use: independent cryptographic and FFI audit; real TPM/HSM
and Windows device verification; CI on clean Windows and Linux; verify full
binary/Python/native SBOM and current advisory results; prolonged coverage-guided
fuzzing under sanitizers; test crash/recovery and realistic load; document and
review authorization/rollback assumptions. Kryptolith stays a local-only lab until
these gates are met. See TEST_REPORT.md for evidence and outstanding checks.

## References

- libsodium secretstream: https://doc.libsodium.org/secret-key_cryptography/secretstream
- Argon2 API: https://docs.rs/argon2/0.5.3/argon2/struct.Argon2.html
- RustSec advisories: https://rustsec.org/
- Source remapping: https://doc.rust-lang.org/rustc/remap-source-paths.html
- TPM and PKCS#11 protocol notes: [hardware-root-v1.md](hardware-root-v1.md)
