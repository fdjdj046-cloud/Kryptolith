# Kryptolith — KMS schema and encrypted backup v1 (v0.7)
Experimental local service. Not a production KMS or an independently audited design.

## Key hierarchy and storage
- The existing 32-byte random vault key becomes the root key. Keep it separate
  from the database, protected using OS permissions. It is not hardware-backed.
- Each monotonically increasing KEK version has a separate random 32-byte key
  encrypted under root with XChaCha20-Poly1305 (24-byte random nonce, 48-byte
  ciphertext+tag). AAD is ASCII `KRYPT-KMS-V1:version-kek\0`, server ID (16),
  version as positive i64 little-endian (8). No raw KEK in SQLite.
- File DEK wrapping: same AEAD and nonce sizes, independent DEK per container;
  AAD is ASCII `KRYPT-KMS-V1:object-dek\0`, server ID (16), version i64 LE (8),
  container ID (16), owner ASCII (remaining, max 32). `kms_object_versions`
  maps the existing object to its KEK version.
- Root verifier: SHA-256(domain `Kryptolith KMS root verifier v2\0` || root).
  New verifier makes old versions reject migrated databases on startup.
- Server opens only after checking root, key versions, all wrapped DEKs and
  KMS audit chain. The Managed and Offline container formats are unchanged.
- Rotate requires an explicit expected active version. Within one SQLite
  IMMEDIATE transaction, verify audit, generate next KEK, authenticate/unwrap
  and rewrap all DEKs, update version mappings, active version and audit head.
  A failure rolls back the transaction. Existing file ciphertext untouched.
  No automatic root rotation, old KEK erasure or DEK replacement. Exposure of
  old DEK or a snapshot and its root is not undone by rotation.
- Migration from local v0.3–0.6 requires all old processes stopped, verified
  backup and explicit `kms-upgrade`. Legacy per-object wrap is decrypted
  with old root and authenticated AAD, then rewrapped in KEK 1. This is one
  transaction. Do not mix server versions or downgrade a migrated DB.

## Scope of authentication
HTTP TLS 1.3, explicit CA, loopback only, no proxy/redirect.
Admin tokens are random 256-bit bearer credentials, separate from user auth.
Stored admin hash: SHA-256(domain `Kryptolith KMS admin token v1\0` || raw token).
No remote admin creation, token issuance, role escalation or raw admin key export.
Local server CLI creates, rotates and revokes admin credentials.
| Route | Operator | Auditor | Normal user |
|---|---|---|---|
| GET /api/v3/kms/status | yes | yes | no |
| POST /api/v3/kms/rotate/{expected} | yes | no | no |
| GET /api/v3/kms/audit | no | yes | no |
Stale expected version returns 409. Invalid credentials 401, wrong role 403.
Admin credentials do not authenticate normal file endpoints. Responses contain
metadata only; no raw root/KEK/DEK. Do not treat status as audit verification.

## KMS audit
Administrative events only: upgrade, admin-add, admin-token-rotate, admin-revoke,
kek-rotate. Existing file-access audit is separate and not HMAC-chained.
Audit key = HMAC-SHA-256(root, `Kryptolith KMS audit key v1\0`).
Tag = HMAC-SHA-256(audit key, domain `Kryptolith KMS audit event v1\0` ||
server ID || preceding 32-byte tag (all zero for first record) ||
sequence i64 LE || UTC seconds i64 LE || actor, operation, detail,
each encoded as u64 LE byte length followed by UTF-8 bytes).
Database stores current head sequence/tag. Auditor request validates every
record, compares head and returns latest 100 events. Not an external anchor:
a privileged root/database operator can forge or roll back history. Records do
not independently authenticate the entire grants, roles, state or database.
No durable proof of actual time or external immutable logs. Backup/restore are
not added to this chain. Metadata/authorization tables are not encrypted on disk.

## KLTBKP01 backup
Password-protected consistent SQLite snapshot + root, not a file backup.
Header (56 bytes): magic ASCII KLTBKP01 (8), random salt (16), libsodium
secretstream header (24), SQLite byte length u64 LE (8). Password-derived
key is Argon2id v0x13, 65536 KiB, t=3, p=4, output 32 bytes. Password 12
characters minimum, max 1024 UTF-8 bytes; use a strong unique random passphrase.
Secretstream XChaCha20-Poly1305; exact header is AAD on every frame.
Encrypted frames: 32-byte root MESSAGE, database MESSAGE frames of up to
1048576 bytes (exact length implicit from header), empty FINAL. Each frame has
17-byte overhead. File length must match exactly, with no trailing bytes.
SQLite Backup API copies a pinned, consistent read into memory, validates
quick_check, foreign keys, verifier, keys and (for current schema) audit.
Legacy snapshots supported before migration. Encrypted output is written to
a temporary file and published without overwrite. Restore authenticates all
frames and validates the snapshot in memory before creating a new directory
with `vault.sqlite` and `vault.key`, no overwrite. A disk error after directory
creation can leave a partial new directory; original backup remains intact.
Unix permissions restricted; Windows filesystem ACL setup remains operator's
responsibility and Windows behavior has not been tested here. Memory wiping
is best-effort, including Rust secrets; SQLite, OS and GUI may retain copies.
No physical secure erasure or hard-crash/durability guarantee claimed.
Backups contain root and entire authorization state at snapshot time, and
must be held securely. Recovery can revert revocation/token/license state;
review before operating and do not run two vault clones as one server.
Backup does NOT include .krypt files, issuer/device keys, TLS keys/CA, passwords
or other files. Preserve separately. Limits: 64 MiB SQLite data, 10000 objects,
256 KEK versions, 100000 KMS events. Do not use for sole copies of important data.
