# Managed V1 — experimental localhost service

## Wire format
74-byte header, little-endian. Same common prefix as Offline: offsets 0–12 magic/version/suite; mode at 12 = 2, flags at 13 = 0, length at 14–18 = 74, container ID at 18–34, Secretstream header at 34–58. Offset 58–74 holds the server instance's random ID. No key, password, URL or executable content in the header. Each encrypted frame authenticates the complete 74-byte header. All frame/metadata rules from Offline V1 remain identical. Offline files keep their 147-byte header and format.

## Server trust and recovery
- Explicit user action on one file; the source is preserved, output cannot overwrite anything.
- Client uses an explicitly supplied HTTPS loopback origin and trusted CA; requires TLS 1.3, verifies certificate and hostname, disables redirects, built-in roots and proxy use. Container cannot select endpoint. Instance ID must match.
- Server issues an independent 32-byte DEK per new object. In DB store only AEAD-wrapped DEK, independent random 24-byte nonce, owner, object ID, active flag. The KEK is a separate 32-byte file created exclusively; never shipped in source, DB or client. Wrap AAD is ASCII `KRYPT-V1:managed-dek` + NUL + server ID (16 bytes) + container ID (16 bytes) + owner ASCII ID. The server is trusted and can recover the keys.
- Local operator provisions independent 256-bit bearer tokens; only SHA-256 digest is saved. Tokens are typed into the client prompt, not supplied in URL/arguments. Revocation of an individual token occurs by rotating it via local administrative command. This is a lab identity model, not OIDC/MFA, user session management, or a hardware identity system.
- Object created Pending; only owner can obtain its DEK at this time. Owner can recover even if commit was interrupted. After full file publication, client commits to Active; owner can retry commit safely. There is intentionally no deletion or permanent lock-out of owner through the API. Abandoned Pending rows are retained; count limit 1000 per owner. Do not lose DB or KEK; make separately secured backups and test recovery.
- Owner may grant a provisioned recipient access to Active objects, and revoke their new key access. Recipient cannot grant/revoke. Owner remains able to fetch DEK. Revocation does not erase any earlier key/plaintext copied by an authorized recipient.
- Operations are scoped to authenticated user and container. Local audit stores successful provisioning, rotation, create, commit, grant, revoke and key retrieval. It is not immutable and does not record every rejected request. No server API exports all keys or accepts files. Server does not disclose contents even though it controls managed DEKs.
- Server's HTTP handlers are limited to loopback in executable v0.3. SQLite replaces the initially proposed PostgreSQL for self-contained, cross-platform lab testing. No HSM/KMS integration yet. Windows directories require private inherited ACLs; Unix files use 0600 at creation. Use a private lab directory.

## API (all except /health require Authorization: Bearer <64 hex chars>)
| Method | Path | Success |
|---|---|---|
| GET | /health | 200, ok |
| GET | /api/v1/server-id | 200, 32 hex characters |
| POST | /api/v1/containers/{id} | 200, exact 32-byte DEK; conflict if ID already exists |
| POST | /api/v1/containers/{id}/commit | 204, owner-only idempotent |
| POST | /api/v1/containers/{id}/key-access | 200, exact 32-byte DEK |
| POST | /api/v1/containers/{id}/grant/{subject} | 204, active object's owner only |
| POST | /api/v1/containers/{id}/revoke/{subject} | 204, active object's owner only |
ID is 16-byte hex; subject ID is 1–32 lowercase ASCII letters, numbers, underscores, hyphens. Responses include Cache-Control: no-store; key response is application/octet-stream. No request body or JSON secrets; raw key resides in TLS/HTTP buffers temporarily. Requests require authorized object scope independently of client. This prototype lacks production quotas beyond per-owner object count, rate limiting, remote authentication, certificate automation, protected audit retention, backup automation, hardware key isolation and independent audit.

For CLI state-changing commands by container path, the client authenticates the complete file into a discard sink before committing, granting or revoking; this avoids trusting unauthenticated header IDs. Emergency revocation by explicit ID is provided separately, still owner-authorized by the server.
