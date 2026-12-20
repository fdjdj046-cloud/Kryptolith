# Hardware-assisted root envelope and recovery v1 (Kryptolith 0.9)
Research prototype. Only at-rest hardware-assisted root protection; not a
full HSM-native KMS, TPM policy seal, attestation, physical-device integrity,
or independently audited design.

## Architecture / trust boundary
The 32-byte existing KMS root is encrypted by a dedicated RSA key whose
private portion remains with the selected provider. KEK versions, DEK
wrapping, HMAC KMS audit, file formats, TLS and authorization remain as v0.7/0.8.
At startup/local administration, authorized RSA-OAEP decrypt returns 64 bytes
including the root, in host memory. No plaintext temporary root file on these
paths. Root then lives in Rust KMS memory until process exit; hardware removal
does not invalidate it. Host/process privilege, memory snapshots, swap,
hibernation, side channels, provider module and admin remain trusted.
Memory cleanup is best effort. A root copied before migration is not revoked,
and root is not rotated by changing provider. No per-request hardware check.

Select software explicitly by normal CLI syntax, hardware by global
`--hardware <trusted-config.json>` prefix. No auto-detection from incoming
envelope, no alternate loader, no fallback on provider failure. Config must be
trusted local data. JSON tagged provider with deny_unknown_fields and
fingerprint exactly 64 lowercase hex characters. No PIN in config/command
line. Hardware providers Linux only in v0.9; Windows software mode remains,
not runtime-tested here. Public identity command observes device properties;
operator must independently authenticate them. A malicious local provider
can lie or run arbitrary native code; do not load untrusted modules.

## Linux TPM 2.0 adapter
Fixed /usr/bin/tpm2_readpublic, tpm2_rsaencrypt, tpm2_rsadecrypt; TCTI
device:/dev/tpmrm0, persistent handles only (0x81......). No object creation,
clearing, eviction, persistent handle changes, device provisioning, or
TPM context downloaded from remote. Reference:
https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_readpublic.1/
https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_rsaencrypt.1/
https://tpm2-tools.readthedocs.io/en/stable/man/tpm2_rsadecrypt.1/
Read binary TPMT_PUBLIC (tpmt), parse RSA and SHA-256 name, require fixedTPM,
fixedParent, sensitiveDataOrigin, decrypt attributes set, restricted and sign
not set, NULL symmetric definition, OAEP scheme SHA-256, RSA 2048/3072/4096,
exponent 65537 (0 default or explicit), modulus exact valid length. Fingerprint
= SHA-256(raw TPMT_PUBLIC). Verify Name = 000b || fingerprint (also accepts
canonical sized TPM2B_NAME encoding). Pin expected fingerprint, use same
verified serialized handle blob from readpublic. Use scheme null to select
dedicated OAEP SHA-256 key scheme, label kryptolith-root-v1 (tool handles
trailing TPM NUL). Root input and output via bounded stdin/stdout pipes only;
tempdir contains public area/name/serialized handle only. Timeout and nonzero
exit fail closed; no secret output logs. Device/OS access must be protected.
This first adapter supports available key with empty auth; no auth secret,
encrypted session, PCR policy or TPM quote integration. The adapter does not
prove physical origin of object/firmware. Actual TPM tools/hardware unavailable
in tested environment; parser and unsupported path tested, interoperability
awaits a real TPM and vendor/operator authorization setup.

## Native PKCS#11 adapter (Linux)
Uses C_GetFunctionList (v2.40 or compatible v3 prefix) through dlopen of
explicit absolute regular module (not symlink), read-only serial user session,
interactive PIN C_Login passed as native buffer; logout/close/finalize on
return, no login retries, pin only in best-effort wiped memory, provider dropped
before TLS serving. Runtime library calls trusted and may block indefinitely;
no separate sandbox or session timeout promised. No key generation, object
attribute mutation, import/export or CKA_VALUE/private exponent reads.
Unique RSA public and private objects with explicit CKA_ID on selected slot;
require CKA_TOKEN, public CKA_ENCRYPT, private CKA_PRIVATE, CKA_SENSITIVE,
CKA_DECRYPT, CKA_LOCAL, CKA_NEVER_EXTRACTABLE, CKA_ALWAYS_SENSITIVE true,
CKA_EXTRACTABLE false. Public modulus/exponent must match on both objects.
No unsupported attributes fallback. RSA-2048/3072/4096 exponent 65537.
Fingerprint = SHA256(ASCII "Kryptolith PKCS11 RSA public v1\0" ||
u16 BE modulus length || modulus big endian || u16 BE exponent length ||
exponent big endian). Pin explicit trusted fingerprint.
CKM_RSA_PKCS_OAEP (9), CKM_SHA256 (0x250), CKG_MGF1_SHA256 (2),
CKZ_DATA_SPECIFIED empty label; fixed 64-byte message, result exact RSA
modulus bytes (or 64 bytes when decrypt). No fallback to RSA-PKCS or SHA-1.
Check required key attributes using C_GetAttributeValue; these are properties
reported by trusted module, not independent evidence hardware exists.
Native Rust FFI isolated in one module, tested with a distribution PKCS#11
header and disposable OpenSSL RSA software fixture. A SoftHSM or vendor device,
different ABI/platform (especially Windows packing), and PINpad/context-specific
login/HSM mechanism support remain to be tested. No production software
provider masquerades as hardware; test fixture source lives only under tests.

## Envelope KLTHWR01
Exact binary length 76 + RSA modulus size. Header: 8-byte magic KLTHWR01,
1-byte provider (1 TPM2 / 2 PKCS11), 1 reserved zero, 2-byte ciphertext length
LE (256,384,512 only), 32-byte provider fingerprint, 32-byte root commitment.
Commitment = SHA256("Kryptolith hardware root secret v1\0" || root).
Encrypted payload: 32-byte root || 32-byte context hash, where context hash =
SHA256("Kryptolith hardware root context v1\0" || provider byte ||
provider fingerprint || root commitment). After RSA-OAEP decrypt verify
exact length, commitment and context using selected provider binding.
No plaintext escape when hardware unavailable. Before publishing, complete
wrap/decrypt round-trip; no-clobber publication in requested directory using
private temporary encrypted file. Root commitment is verifier for a random
256-bit root, not intended to hide a low-entropy password.
Only explicitly selected provider may decode. Envelope metadata alone is
not trusted. A compromised public key can encrypt a substitute chosen root,
but the vault's existing root verifier and authenticated DEKs reject mismatch.

## Database binding and migration
v0.7/v0.8 software vaults stay compatible. For hardware vaults, new
`vault_root_policy` singleton provider and fingerprint, and vault.key_id =
SHA256("Kryptolith bound vault root verifier v1\0" || provider byte ||
fingerprint || root).
Vault startup verifies requested source binding equals DB policy, verifier,
all KEK/DEK wrapping and KMS audit chain. Old servers reject protected verifier.
`root-protect`: stop every server instance, backup first; verify existing
software vault and all keys, write verified new hardware envelope without
overwrite, bind policy and update verifier and root-protect KMS event in same
IMMEDIATE transaction. No existing root file deletion; move old raw key to
approved offline custody after recovery tested. Old-process memory remains
valid, so stop it first. Transaction rollback may leave unused envelope,
and init failure may leave unusable newly-created files. No whole DB anti-
rollback or hostile filesystem/privileged operator guarantee. No automatic
active hardware provider rotation; authorized recovery permits rebind on a
new snapshot and records root-recover event.

## Backup and two-custodian recovery
Existing KLTBKP01 encrypted stream (see kms-v1.md) still contains root and
SQLite snapshot. Protected snapshot includes root policy and protected
verifier; software backup path refuses protected DB. Hardware backup opens
explicit matching provider. Portable backups deliberately allow recovery
without the old device; compromising sufficient backup credentials bypasses
hardware custody. Password-mode backups remain supported; protect with
strong unique password. Protected DB cannot restore through software CLI;
explicit new hardware config required. Snapshot DB & root verified in memory,
copy to writable in-memory SQLite, bind new provider and append root-recover
event, validate again, create new private directory with vault.kroot and
vault.sqlite only (no raw vault.key). Old protected envelope remains untouched.
Legacy v0.3-0.6 backup must restore software and upgrade KMS first.
Restore snapshot can restore historical grants, revoked identities/license
states; review in isolation before production. Old unprotected backups
can restore old software state by design; no external rollback anchor.

`kms-backup-quorum` uses random 32-byte recovery secret S, backup password
= lowercase hex(S) (64 UTF-8 bytes, existing Argon2id derivation). Random
independent 32-byte A, B=S XOR A. Both shares needed to reconstruct S; a
single share carries no information about S (assuming secure randomness).
Two shares are a 2-of-2 scheme, not Shamir 2-of-3; no multiparty runtime
authorization, no external quorum service. 57-byte share: KLTRCV01 (8) ||
random set ID (16) || index (1, either 1 or 2) || share bytes (32).
Reconstruct only from two distinct indices in same set; altered/mixed/wrong
shares fail set checks or backup AEAD. No standalone share authentication
except encrypted backup verification; both secret share files require
private permissions, store separately with independent custodians. Do not
ship shares with backup, expose in chat or log. Both shares lost/not available
means no recovery from that backup. Backup/share creation is multi-output,
not atomic across filesystem resources: failure can leave incomplete new
set, never overwrite existing outputs; create another set at new paths and
verify a restore before relying on it. During recovery both shares enter
one trusted process; operator can retain/reconstruct password/root.

Current limitations: no hardware-held KEK/DEK per operation, no hardware
audit anchoring, no sealed PCR or TPM attestation, no secure clock, no
hardware anti-rollback, no Windows hardware root support, no production HSM
interoperability evidence. Key memory, local process, module, permissions
and recovery custodians remain trusted. Real hardware provisioning and
device-specific testing required before operational use.
