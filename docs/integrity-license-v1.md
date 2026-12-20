# Kryptolith Integrity & Licensing v1 (Kryptolith 0.5.0)

Experimental, self-contained signing and licensing protocol. No embedded signing secret,
no automatic execution, no anti-debugging or process instrumentation. File encryption
and Managed key authorization remain unchanged. Signing does not encrypt a file.

## Trust boundaries

- Issuer: holds the password-protected signing key. Keep it on a trusted administration
  machine; never distribute it or its password to clients. Use separate issuer keys for
  distinct products/deployments when practical. Back up encrypted keys independently.
- Verifier: receives a trusted public key through an authenticated channel. Pin the key
  in application policy or protected configuration. Do not select a public key supplied
  by the untrusted file/license. The issuer key cannot be reconstructed from public
  key material under the assumed security of Ed25519; this says nothing about a
  compromised issuer or a verifier whose executable has been patched.
- Online authority: the existing local TLS server stores registered exact license digests,
  subject, expiry and irreversible revoked state. Local DB/KEK administrators are trusted;
  no public registration or revoke API. Client verifies signature, policy, dates, mode,
  signed server ID AND authenticated online status. No Offline fallback.
- Offline: only signature, expected product/subject, signed mode and local clock are
  checked. Subject is a label, not a proof of user identity. No remote revocation, hardware
  binding, clock rollback resistance, license confidentiality or real-time entitlement.
- Online: the account token identifies the subject. Revocation affects future checks;
  it cannot undo already completed authorized work, and database rollback can restore
  past state. A compromised local verifier or server can defeat its decisions.
- The formats are new, separate from OS Authenticode, ELF signing or notarization.
  File manifest binds bytes and size, not the file path, version or release channel.

## Binary formats (all integers unsigned little-endian)

Magic identifiers also serve as distinct signed domains. Parsers enforce exact size,
known modes and identifier lengths, reject trailing data and validate before use.
Ed25519 is ordinary detached Ed25519 from libsodium, not Ed25519ph. SHA-256 is streamed
over the complete selected file, then the short manifest payload is signed. References:
RFC 8032 section 7.1, libsodium public-key signatures, and existing Kryptolith crypto
parameter definitions. No secret crypto algorithm or proprietary obfuscation.

### .kkey — encrypted issuer seed (96 bytes)

| Offset | Bytes | Value |
|---:|---:|---|
| 0 | 8 | ASCII KLTKEY01 |
| 8 | 16 | Random Argon2id salt |
| 24 | 24 | Random XChaCha20-Poly1305 nonce |
| 48 | 48 | Authenticated encrypted 32-byte random signing seed + 16-byte tag |

KEK: Argon2id v0x13, 65,536 KiB, t=3, p=4, output 32 bytes. Password UTF-8 bytes
(up to 1024; generation requires at least 12 characters; use strong independent
passphrases). AAD is bytes 0..48. Public key derived from decrypted seed by libsodium.
Seed, KEK and expanded private key are zeroized best effort; no guarantee against
privileged memory access. File creation uses temporary file and no-clobber publication.

### .kpub — public key (40 bytes)

ASCII KLTPUB01 (8) followed by Ed25519 public key (32). This file is not a certificate.
Compare SHA-256 of the entire .kpub through a trusted channel if distributing it manually.

### .ksig — file manifest (112 bytes)

| Offset | Bytes | Value |
|---:|---:|---|
| 0 | 8 | ASCII KLTSIG01 |
| 8 | 8 | File length |
| 16 | 32 | SHA-256 of complete file content |
| 48 | 64 | Ed25519 signature over bytes 0..48 (exclusive end) |

Verify signature using trusted key before hashing target file, then compare both length
and hash. Empty files supported. Files are read-only; outputs are new separate documents.
Do not modify inputs during signing or verification. This is snapshot integrity, not a
continuous monitor or a guarantee about a later execution of the path.

### .klic — signed license (125–187 bytes)

| Offset | Bytes | Value |
|---:|---:|---|
| 0 | 8 | ASCII KLTLIC01 |
| 8 | 1 | mode: 0 Offline, 1 Online |
| 9 | 16 | randomly generated nonzero license ID |
| 25 | 16 | zero Offline; nonzero server ID Online |
| 41 | 8 | issued UTC Unix seconds |
| 49 | 8 | expires UTC Unix seconds |
| 57 | 1 | product length (1–32) |
| 58 | variable | ASCII lowercase product ID |
| next | 1 | subject length (1–32) |
| next | variable | ASCII lowercase subject ID |
| end | 64 | Ed25519 signature over all preceding bytes |

Both IDs allow only a–z, 0–9, underscore and hyphen. Validity in [issued, expires);
maximum 366 days. Immutable claims. Renewal creates a fresh ID/new signed document;
an old Online ID cannot be re-registered or un-revoked. Reissue and revoke separately.
Clients must independently supply expected product/subject/mode, not read them from
the untrusted license and then treat them as an authorization decision.

## Online protocol (local TLS 1.3)

Existing Managed client trust store, loopback-only origin, no redirects/proxy,
bearer token, server identity check. Operator obtains the ID using
`kryptolith-server identity <db> <kek>`, then creates a signed Online license.
`license-register <db> <kek> <license> <trusted-public>` validates the signed document,
clock and server ID, requires an existing subject account, then inserts its SHA-256
digest in SQLite. Never use an arbitrary public key taken from a license sender;
the local operator is responsible for trust. `license-revoke <db> <kek> <license-id>`
sets revoked=1 and records an audit event. DB/KEK must be protected.

Client validates claims locally, then GET /api/v1/licenses/{id-hex}/{digest-hex}.
The token subject must equal the registered subject, the full license digest must
match, expiry must be in the future, and revoked must be false. HTTP 204 is success;
HTTP 403 on denied, 401 on unauthenticated, 400 on malformed input. No-store.
Any other response/network error denies authorization. License bytes do not need to
travel over the network; digest and ID do. No lease/cached approval.

Existing vaults get an additive licenses table when opened with the matching KEK.
Back up DB/KEK and use a test copy before migration. No remote migration tool.

## Integration API

Rust: `kryptolith_integrity::verify_offline_license`, or
`kryptolith_protocol::ManagedClient::verify_online_license`.
`inspect_license` and `verify_claims` check signed claims only and **cannot** authorize
Online usage on their own. Avoid them in consumer authorization paths.

C ABI: existing file ABI v1 preserved. New independent signing ABI v1:
`kryptolith_signing_abi_version`, `kryptolith_signing_run`,
`kryptolith_signing_request` in crates/kryptolith-sdk/include/kryptolith.h.
Operations 10–17, error buffer and result as in existing ABI. Successful license
operations return id_kind=3, id and UTC expiry in result.bytes. Online issue only
creates an unregistered license. Use K_VERIFY_ONLINE (not K_VERIFY_OFFLINE) for online.
See examples/verify_license.c for a minimal consumer.

## Limits

Local research prototype, not independently audited. No native OS signing, hardware
binding, protected clock, reboot-resistant secure storage, product-level roles,
key rotation/certificates, protected audit retention, or remote production service.
No software-only check is unpatchable on a machine fully controlled by its user.
