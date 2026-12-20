# Kryptolith v0.6 — Device identity and proof of possession (experimental)

## Trust and limits

A device ID is SHA-256 of a canonical public-key document. No MAC address,
disk/CPU serial, registry machine GUID, or other hardware fingerprint is collected.
The issuer signs the expected device ID in a new bound-license format; the verifier
requires possession of the matching device private key.

Three explicitly selected providers:
- software: random Ed25519 seed encrypted at rest; a copy of the key file + password
  can reproduce the identity. Intended for labs and interoperability, not non-clonability.
- windows-tpm: Microsoft Platform Crypto Provider via NCrypt; creates or opens a
  user-scope named ECDSA P-256 key, requires provider hardware flag and zero export
  policy, exports only public ECC blob. No Microsoft Software KSP fallback.
  Compatible hardware, driver/provider support and permissions are required.
  The source module was type-checked against windows-sys declarations on Linux;
  it was not linked or run on Windows. Some hardware/KSPs may reject the requested
  algorithm/properties; an error is returned, never a fallback. If creation fails
  after finalization, the named key may exist; inspect via normal OS administration.
- linux-tpm: opens a preprovisioned accessible P-256 signing key context with
  /usr/bin/tpm2_readpublic and /usr/bin/tpm2_sign, explicitly using
  device:/dev/tpmrm0. Converts public PEM with /usr/bin/openssl, verifies strict
  P-256 SPKI and ECDSA DER, transforms signature to fixed r||s. Requires the
  context file and a key usable by the process without password arguments.
  This adapter never provisions a TPM hierarchy, imports, persists, evicts,
  clears or deletes a key; no automatic key creation on Linux.
  No TPM device/tools present in development environment. The DER/point parser
  and software signature interoperability are tested; the actual tools aren't.
  An externally provisioned key might be imported rather than generated in TPM.
  Resource-manager device may be virtual. Neither this nor Windows provider
  claims constitute remote hardware attestation.

Server verifies cryptographic possession, not key provenance. It cannot
distinguish a software-generated P-256 public key from a TPM-generated one.
Remote EK/AK certificate checking, TPM quote/PCR policy, non-exportability
attestation, key recovery, trusted clock, physical device proof and hardware
validation are FUTURE tasks. The server and app must trust local administrative
configuration; compromised devices can invoke their own keys or patch verifier
logic. No stealth, execution interception, automatic encryption or anti-analysis.

## Wire formats

### .kdkey (software only), 96 bytes
ASCII KLTDEVK1 (8), random salt (16), random nonce (24),
XChaCha20-Poly1305 encrypted 32-byte random seed + tag (48).
Argon2id parameters and AAD follow .kkey (distinct magic).
Never distribute private .kdkey; use strong password, protect backups. No
interchange with issuer signing key. Software secrets cleaned best effort.

### .kdev, canonical device public document
ASCII KLTDEV01 (8); 1-byte algorithm:
- 1: Ed25519 32-byte public point, total 41 bytes
- 2: ECDSA P-256 65-byte SEC1 uncompressed point, total 74 bytes
No trailing bytes; device ID = SHA-256 of full canonical document. Curves and
signatures checked using libsodium/ring. Not a certificate, no device metadata
or assertion of origin. Admin obtains public file through a trusted channel.

### .klic, bound v2, 157–219 bytes
See integrity-license-v1.md for v1. v2 uses distinct magic KLTLIC02, same mode,
license ID, server ID and timestamps, then inserts required nonzero 32-byte
device ID at offsets 57..89, before the product/subject fields. Ed25519 issuer
signature covers the entire payload including device ID. No change to v1.
Legacy verify functions explicitly reject any v2 license; use separate bound
verification functions. Old servers cannot authorize bound licenses because
they are stored in a separate table, not in legacy licenses.

### Proof transcript (156 bytes)
ASCII bytes of "Kryptolith device proof v1" followed by NUL, then:
1-byte online flag (0/1), server ID (16, zero offline), license ID (16),
SHA-256 exact signed license document (32), device ID (32), random nonce (32).
All byte arrays fixed length; Ed25519 signs exact transcript; ECDSA P-256
signs SHA-256 transcript with 64-byte big-endian r||s. Algorithms come only
from canonical registered public key. Transcript encodes domain, account/product
indirectly via signed license digest, exact server, license, key and fresh nonce.

## Offline verification

Verify issuer signature, expected product/subject/mode, expiry and device ID
against chosen signer. Generate fresh 32-byte nonce, obtain signature and verify
with public key. Do not equate copied software key with physical device.
No offline revocation or rollback-resistant local clock. Offline and Online
are distinct signed modes; no automatic downgrade.

## Online registration and verification

Local administrator:
1. Obtain trusted .kdev document; register it for an existing user using
   device-register. The administrative action records public key association,
   NOT evidence that its origin was hardware. Proof is required at use.
2. Issue Online bound license for device ID and exact vault server ID.
3. license-register verifies issuer signature, mode/time/server, existing
   active device and matching subject, stores exact digest separately.
4. device-revoke permanently revokes future online checks for all its bound
   licenses. license-revoke revokes only the supplied license. Duplicate ID
   registration rejected; renewal is a new signed license ID. No private device
   key or issuer key stored on the server.

Client uses existing TLS 1.3, explicit CA, no redirects/proxy and per-user token.
First verify license signature and policy, then server identity and:
- POST /api/v2/device-licenses/{license-id-hex}/{digest-hex}/challenge
  checks token subject, registered active license, expiry and active device.
  HTTP 200 raw 32-byte random nonce; expires in 60 seconds server time.
  Max eight outstanding per authenticated subject; expired challenges purged on
  successful creation. Challenge has no key or license plaintext.
- POST /api/v2/device-licenses/{id}/{digest}/proof/{nonce-hex}
  body = exactly 64 bytes fixed signature. On matching token/nonce/id/digest,
  consume challenge transactionally (including invalid sized <=64 or invalid
  signatures), check expiry and current device/license state, verify transcript.
  Oversized bodies rejected before handler. 204 only on success. Wrong account
  cannot consume another account's nonce. Replays denied, no cached approval.
  401/403/429 or any network/other failure denies. Cache-Control: no-store.

Both admin revoke and challenge processing use immediate SQLite transactions.
Testing includes expiration, replay, wrong user/proof, revocation after restart,
legacy endpoint denial. Local server and DB remain trusted; rolling back DB can
roll back revocation/nonce state, so protect backups and do not deploy publicly.

## SDK

New independent device ABI v1 preserves file and signing ABIs:
kryptolith_device_abi_version, kryptolith_device_run,
kryptolith_device_request/result (operations 20–26) in kryptolith.h.
For bound license consumer use Rust integrity::verify_bound_offline or
ManagedClient::verify_bound_online. inspect_bound_claims alone is not authorization.
Use a trusted issuer public key and expected product/subject policy; do not
accept those as configuration from an untrusted license. No secret in CLI args.
In the GUI software password and user token are entered separately, masked and
cleared on submission. Qt/Python may retain earlier copies in memory.
