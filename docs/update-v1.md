# Secure Update v1 (Kryptolith 0.8)
Experimental local signed release verification. No downloading or execution.
The model is inspired by the separation of offline keys, version checks,
thresholds and expiration in The Update Framework:
https://theupdateframework.github.io/specification/draft/
This is intentionally **not TUF compliant**, and not a substitute for a maintained
TUF client, OS package signing, or independently audited update framework.

## Roles and public trust
- The release signer is independent of file/license issuers and the KMS.
- Generate three distinct Ed25519 key pairs. Keep each encrypted private key on
  a separate offline signer machine; independently scrutinize the proposed
  release before signing. Threshold exactly 2 of 3; 3 valid signatures also
  accepted. Supplying an extra invalid, duplicate, or unknown signature rejects
  the package rather than ignoring it. No raw private key exported by SDK.
- Encrypted signer: magic KLTUPK01 (8 bytes), random salt (16), random nonce (24),
  XChaCha20-Poly1305 wrapped 32-byte seed + 16-byte tag (48). Header (48 bytes)
  used as AAD. Argon2id v0x13 65536 KiB, t=3, p=4, output 32 bytes. Password
  minimum 12 UTF-8 characters, max 1024 bytes; choose a strong unique random
  passphrase. Release public key: KLTUPP01 (8) || Ed25519 public key (32).
  Fingerprint SHA-256(raw public key).
- Trust bootstrap: obtain/authenticate all three fingerprints out of band.
  The operator initializes a *new* state.sqlite using chosen baseline
  version/sequence matching established trust. Stored sorted three keys are
  immutable by supported operations. Operator is trusted; a malicious initial
  choice or OS/local state compromise is outside this guarantee. No embedded
  production signing roots are shipped. Never initialize automatically from keys
  in an untrusted release directory.
- Every state is bound to the local OS/architecture and client/server role.
  Supported targets: client/server-linux/windows-x86_64/aarch64. Linux x86_64
  tested. Manifest authoring supports all listed targets; it does not inspect
  ELF/PE architecture or embedded application version. Publisher verifies that.

## Metadata
The canonical manifest is UTF-8 compact JSON in exactly this fixed field order:
schema (1), product ("kryptolith"), target, version (three canonical unsigned
decimal components), sequence (1..i64::MAX), issued (Unix UTC seconds),
expires (Unix UTC seconds), files (array of objects each with name, bytes,
sha256, in this order). SHA-256 fields lowercase ASCII hex. No whitespace,
duplicate or unknown fields or noncanonical encoding. Parse then serialize
and compare exact bytes. Ordered filenames strictly increasing lexicographic
ASCII with no duplicate. Manifest max 64 KiB, 1..128 entries, 1 GiB per file,
2 GiB total; no directories, archives, symlinks, traversal or absolute paths.
Names lowercase ASCII letters/digits/period/underscore/hyphen, start with
alphanumeric, max 96 bytes, cannot end in period and reject common Windows
reserved names. Only exact flat file set allowed. Issued <= now < expires;
maximum validity 90 days. Sequence and numeric triplet both must strictly
increase beyond persisted state, not just one of them.

Detached signature .krsig is 104 bytes: magic KLTUPS01 (8) || raw Ed25519
public key (32) || Ed25519 signature (64). The signed message is
ASCII domain "Kryptolith release manifest v1\0" (NUL terminator) ||
canonical manifest bytes. Use different release keys than general signatures.
All signature bytes and identities are checked; manifest binds role, OS,
arch, expiry, version, sequence and all file lengths/hashes.

## State and explicit staging
SQLite holds local target, last accepted version, sequence, acceptance UTC
timestamp, SHA-256 of exact accepted manifest, and three pinned public keys.
Use protected directory and restrictive OS permissions. On Unix create files
0600 / directories 0700; Windows requires operator-supplied ACLs. State is
not an installed-program version database and is not hardware-backed.
Clock must not precede last accepted timestamp. Complete state rollback,
deletion/reinitialization, local clock manipulation, malicious administrator,
or threshold key compromise can undermine protection. No key revocation or
root rotation in v0.8; plan separate authenticated transition and deployment.
Keep safe copies of signer keys, do not roll back trust-state to a stale copy.

- Check: validate canonical metadata, freshness, target, version, sequence,
  signatures, exact file set, file sizes and digests. Does not advance state.
- Stage: SQLite IMMEDIATE transaction serializes acceptance across processes.
  Repeat verification (including signatures), reject existing destination,
  create new private directory with payload/ and verified release.kmanifest +
  fingerprint-named signatures. Copy each file from one open handle while
  hashing these exact copied bytes; sync and verify written payload a second
  time, sync metadata/directories where supported. Recheck clock/version
  condition, update local state and commit transaction. No executable
  permissions enabled by updater on Unix; no execution. Original source,
  currently installed programs and user data remain untouched.
- Verify-staged: check exact accepted manifest digest, target/sequence/version,
  signature evidence and all payload bytes. This is integrity verification of
  already accepted content, not a fresh release acceptance. An expired
  previously accepted manifest remains verifiable, but can't be newly staged.
- If any failure occurs before state commit, the prior DB state remains;
  after creating the new destination a failed operation may leave an
  unaccepted partial directory (never use or execute it). Do not clear or
  overwrite old directories automatically. State commit and filesystem
  publication are not a single cross-resource atomic commit; sudden power
  loss/disk errors/hostile concurrent local file changes are not proven safe.
  When in doubt, inspect status and run verify-staged before manual deployment.
- No network, updater daemon, automatic downloads, installation, service
  restart or running executables. Client and server releases are independently
  staged and must be manually deployed after verification and a compatibility,
  backup and recovery plan. Do not equate signed release with benign content.
  No protection if release publishers sign malicious/incorrect software.

## Reproducibility
Use identical source checkout, Cargo.lock, Rust toolchain, host toolchain
(linker/C compiler), dependency bytes/features, OS/arch, and fixed
SOURCE_DATE_EPOCH. Record rustc -Vv and cargo -V. Linux example:
```sh
export SOURCE_DATE_EPOCH=1797724800
export CARGO_TARGET_DIR="$HOME/kryptolith-build-a"
bash scripts/build_release.sh --offline
python3 scripts/package_release.py bundle "$CARGO_TARGET_DIR/release" "$HOME/client-a" client linux
python3 scripts/package_release.py bundle "$CARGO_TARGET_DIR/release" "$HOME/server-a" server linux
export CARGO_TARGET_DIR="$HOME/kryptolith-build-b"
bash scripts/build_release.sh --offline
python3 scripts/package_release.py bundle "$CARGO_TARGET_DIR/release" "$HOME/client-b" client linux
python3 scripts/package_release.py bundle "$CARGO_TARGET_DIR/release" "$HOME/server-b" server linux
python3 scripts/package_release.py compare "$HOME/client-a" "$HOME/client-b"
python3 scripts/package_release.py compare "$HOME/server-a" "$HOME/server-b"
```
Use new target directories for independent clean builds. Script sets no
incremental build, fixed TZ/locale and remaps Rust workspace/Cargo/target
paths. Offline flag requires pre-fetched locked dependencies. The compare
tool fails if file sets, sizes or byte hashes differ; differences are not
silently normalized. Remapping Rust paths does not guarantee reproducible
native C build dependencies or linking. Windows reproducibility not verified.
No claim of cross-platform binary equivalence, pinned OS container/compiler
image or reproducibility on arbitrary machines. Manifest serialization is
deterministic (same file contents, names, timestamps, role, sequence, version).
Manifest/signatures use explicit metadata, not build-time wall clock.
