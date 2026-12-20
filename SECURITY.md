# Security

Experimental research prototype, not independently audited. Serve binds only
to loopback. Use private directories, synthetic test copies and independent
backups. Managed vault operator is trusted and can recover each key; revoke
only controls new requests, not previously copied plaintext or keys. Never
publish test CA keys, TLS keys, server KEK, database or user tokens.

Report findings with version, platform, reproducible test case, expected
and observed behavior; never include private passwords, keys or personal files.
Use the repository's private vulnerability reporting channel if enabled; otherwise
ask the maintainer for a private channel. Never disclose exploit details or
secrets in a public issue. No private security mailbox is configured here.

Studio does not persist entered passwords or tokens. Memory cleanup is best effort;
Qt, Python and system libraries can retain copies. The session history is not a
security audit log. Windows has not been verified here; see TEST_REPORT.md for Release results.


Keep issuer .kkey files and passwords on trusted administration machines.
Distribute .kpub through authenticated channels; never trust a public key chosen
by the license itself. Offline subject is a label and expiry uses local time.
Online verification must also check live server authorization. Local DB rollback
or a compromised verifier can undermine revocation. No platform code signing,
hardware-bound trust or unpatchable checks are claimed.


Device ID is a public-key hash; possession proof is not hardware provenance.
Software device keys are copyable. TPM adapters are explicit and fail closed,
but neither was runtime-tested on hardware. No TPM remote attestation, PCR
binding, secure clock, key recovery, destruction, or anti-analysis behavior.
Keep .kdkey files, TPM contexts and device passwords private. Register trusted
public documents only, and protect server DB from rollback or tampering.

## KMS v0.7
The root remains a local 32-byte secret and the vault operator remains trusted.
Versioned KEK rotation cannot revoke an already disclosed DEK or erase old
snapshots. KMS administrative event HMAC chain has no external anchor; it does
not protect against whole-database rollback or an operator with root and does
not authenticate all authorization tables. Backup packages include the root
and authorization state; protect their passwords and never publish backups.
Restore only to a new directory and review historical revocations before use.
Stop all legacy server instances before migration; test recovery first. No
hardware KMS, remote deployment, high-availability, production-scale or
hard-crash consistency claims; see docs/kms-v1.md.

## Secure Update v0.8
Local release verification and staging only. Use three independently verified
release public keys, require 2 of 3 signatures, keep signer secrets offline.
The local trust DB is security-critical state: local compromise, reset/rollback,
clock manipulation, or threshold signing-key compromise can undermine
verification. No automatic root rotation or revocation; no authenticated
remote repository, OS installation or launch. A staging operation can leave
an unaccepted new directory after failure; always verify the exact current
accepted release before manual deployment. Do not trust a package merely
because a publisher signed it. Record the trusted toolchain and independently
compare builds. No universal cross-platform reproducibility claim. See
docs/update-v1.md, TEST_REPORT.md.

## Hardware-assisted root protection v0.9
Only at-rest protection, not fully nonexportable KMS root. The dedicated RSA
private key is not exported by supported operations, but the root itself is
unwrapped into host process memory. Host privilege, trusted provider module,
device access, configuration authenticity and recovery custody remain trusted.
No live hardware presence/attestation, PCR policy, hardware anti-rollback,
or per-operation HSM controls. Stop every prior server before conversion.
Original raw keys and old backups are never erased/revoked by migration.
Protected DB verifier rejects raw-source fallback. Two-share backups use
2-of-2 XOR, require both shares and backup; protect independent custodians and
test recovery. Physical hardware and Windows root backend are not verified.
See docs/hardware-root-v1.md and TEST_REPORT.md.

## 1.0.0-rc.1 verification boundary
Review docs/threat-model-v1.0-rc1.md and TEST_REPORT.md. Explicit zeroizing
Argon2 work memory and eliminating a plaintext read buffer reduce residual
data; do not defend against memory extraction, swap, snapshots or compromised
host. SQLite structural/foreign key checks detect corruption and invalid
relationships, not authenticated authorization state or database rollback.
Deterministic parser mutation tests are limited; not coverage-guided fuzzing
or an independent audit. SBOM is a lockfile inventory, not complete native
or binary inventory. RustSec CI evidence must be inspected separately.
Signed update format remains numeric, not SemVer prerelease-aware.
