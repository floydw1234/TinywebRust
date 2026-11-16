# TinyWeb setup and enrollment HTTP API

All endpoints are unauthenticated unless stated otherwise. Request and
response bodies are JSON unless stated otherwise. Successful and error
responses have `Content-Type: application/json`. Every error body has the
shape:

```json
{"error": "<message>"}
```

Public keys and signatures are encoded as hex strings. A public key is
32 bytes, so its hex form is 64 characters. An Ed25519 signature is
64 bytes, so its hex form is 128 characters. The node emits lowercase
hex; hex decoding accepts upper- or lowercase digits but rejects odd
lengths and non-hex characters. Certificate fields are the hex encoding
of the raw serialized bytes described below.

Wrong-method requests to a known path return HTTP 405 with
`{"error": "Method Not Allowed"}`. Unknown paths return HTTP 404 with
`{"error": "Not Found"}`.

## POST /setup/founder

Phone-driven first-run setup. This is the HTTP counterpart of the
`bootstrap-founder` CLI subcommand: the phone generates all keys
locally, and only public keys and the member-signed device certificate
reach the node.

Unauthenticated. It only succeeds while the household has no member at
all. If the household already has **any** member, it refuses with
HTTP 409 (this check runs after the body parses as JSON, before field
validation):

```json
{"error": "Household already has a member; founder setup is only available on a fresh node"}
```

### Request

All six fields are required.

| Field | Type | Encoding / rules |
| --- | --- | --- |
| `display_name` | string | Stored trimmed; must be non-empty after trimming. |
| `device_label` | string | 1-64 characters of `[A-Za-z0-9._-]`, never `.` or `..`; must equal the `label` inside `device_cert`. |
| `member_pubkey` | string | Hex, 32 bytes (64 hex chars). The founding member's Ed25519 public key. |
| `device_pubkey` | string | Hex, 32 bytes. The first device's Ed25519 public key. |
| `device_cert` | string | Hex of the serialized `DeviceCertificate` protobuf (see "Device certificates" below). Must bind exactly `member_pubkey` + `device_pubkey`. |
| `recovery_pubkey` | string | Hex, 32 bytes. The household recovery (backup card) public key. |

Example:

```json
{
  "display_name": "Founder",
  "device_label": "phone",
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>",
  "device_cert": "<hex of serialized DeviceCertificate>",
  "recovery_pubkey": "<64 hex chars>"
}
```

### Validation (bad input -> HTTP 400)

In order (the body must parse as JSON before the fresh-household
check above can run):

1. The body must be valid JSON, else `{"error": "Invalid JSON body"}`.
2. `display_name` must be a string and non-empty after trimming, else
   `{"error": "Missing or invalid display_name"}`.
3. `device_label` must be a string satisfying the device label rules
   above (the same `validate_device_label` rules the member keystore
   applies when a device key is created), else
   `{"error": "Missing or invalid device_label"}` or
   `{"error": "Invalid device label"}`.
4. `member_pubkey`, `device_pubkey`, and `recovery_pubkey` must each be
   hex decoding to exactly 32 bytes, else
   `{"error": "Missing or invalid member_pubkey"}` /
   `{"error": "Missing or invalid device_pubkey"}` /
   `{"error": "Missing or invalid recovery_pubkey"}`.
5. `device_cert` must be present (`{"error": "Missing device_cert"}`),
   must be hex (`{"error": "Invalid device_cert"}`), and must decode as
   a `DeviceCertificate` protobuf
   (`{"error": "Invalid device certificate"}`).
6. The certificate's `member_pubkey` and `device_pubkey` must equal the
   request's, else
   `{"error": "Device certificate does not match member/device pubkey"}`.
7. The certificate's `label` must equal `device_label`, else
   `{"error": "Device label does not match device certificate"}`.
8. The certificate must verify at the current time: the Ed25519
   signature by the member key over the device-certificate digest (see
   below) must verify, and the certificate must not be expired
   (`expires_at` of 0 never expires; otherwise it is valid strictly
   before `expires_at`), else
   `{"error": "Device certificate rejected"}`.

A rejected request creates no records. A store failure returns
HTTP 500 `{"error": "Internal error"}`.

### Success

HTTP 200:

```json
{"member_pubkey": "<64 hex chars>", "device_pubkey": "<64 hex chars>"}
```

echoing the request's member and device public keys.

### Records created

Exactly the records `bootstrap-founder`
(`bootstrap_founder_in_store`) creates, so an HTTP-created founder is
indistinguishable from a CLI-bootstrapped founder in the database:

- `users`: one row, `pubkey` = hex text of `member_pubkey`,
  `username` = the (trimmed) `display_name`, `is_active = 1`.
- `devices`: one row for (`member_pubkey`, `device_pubkey`) with
  `label` = the certificate label, `cert` = the serialized certificate
  bytes, `cert_hash` = SHA-256 of those bytes, `status = 'active'`,
  and `issued_at` / `expires_at` taken from the certificate.
- `recovery_approvers`: one row, `recovery_pubkey` = the request's
  recovery key, `label = 'backup card'`. (The recovery key is **not**
  copied into the enrollment row below; that column stays NULL, as in
  the CLI path.)
- `enrollments`: one audit row with `member_pubkey`, `device_pubkey`,
  `cert_hash`, `approver_kind = 'founder'`,
  `approver_member_pubkey = NULL`, `approver_device_pubkey = NULL`,
  `recovery_pubkey = NULL`, `approval_signature` empty (zero bytes),
  and `approval_timestamp` = `created_at` = the setup time (epoch
  seconds). There is no founder/parent flag column anywhere: founder
  status **is** this `approver_kind = 'founder'` enrollment record
  plus the active user/device/recovery rows above.

## GET /setup/status

Unauthenticated first-run probe. No parameters.

HTTP 200:

```json
{"fresh": true, "member_count": 0}
```

- `fresh` (boolean): true iff there are zero members.
- `member_count` (number): the number of rows in `users` (any active
  state).

After a successful `POST /setup/founder` the same call returns
`{"fresh": false, "member_count": 1}`. A store failure returns
HTTP 500 `{"error": "Internal error"}`.

## Device certificates

A device certificate is the `DeviceCertificate` protobuf message
(`content.proto`: `member_pubkey`, `device_pubkey`, `label`,
`issued_at`, `expires_at`, `signature`) stating "device key D belongs
to member M", signed by the member key. It is constructed locally by
the joining/founding device with `identity::create_device_certificate`
(or `issue_device_certificate`); the member secret never leaves the
device.

The signature is Ed25519 by the member key over:

```
SHA256("TWDEVCERT\0" || member_pubkey || device_pubkey
       || issued_at (u64 LE) || expires_at (u64 LE) || SHA256(label))
```

Verification (`identity::verify_device_certificate`) checks the field
lengths (32-byte keys, 64-byte signature), that signature against the
certificate's own `member_pubkey`, and expiry.

The **serialized protobuf bytes** of the certificate are what the node
stores in `devices.cert` (and in a pending `pairing_codes.cert`), and:

```
cert_hash = SHA256(serialized DeviceCertificate bytes)
```

The hex form of those same serialized bytes is the `device_cert`
request field of both `POST /setup/founder` and `POST /enroll/begin`.

## POST /enroll/invite

An enrolled parent member mints a single-use invite code that a
joining member can redeem for immediate approval, so joining can
happen from a QR code the parent shows. Signed: the request
carries the parent's TWREQUEST headers (`X-User-Pubkey`,
`X-Signature`, `X-Timestamp`, member key over
`SHA256("TWREQUEST\0" || method || path || query || timestamp || pubkey)`),
exactly like other signed endpoints. No request body is required.

Only parent members may mint. This codebase has no separate
parent role column: a parent approver is an enrolled member in
good standing, the same standing `POST /enroll/approve`'s parent
path and `GET /enroll/pending` require — a registered member
with at least one device on record. The founding member
qualifies as the enrolled founding parent.

### Responses

Success, HTTP 200:

```json
{"code": "<32 hex chars>", "expires_at": 1700086400}
```

- `code`: the invite code, 16 random bytes hex-encoded (32
  chars, the same strength as pairing codes), shown once here
  for the parent to display as a QR. Only SHA-256 of the code
  is stored server-side (`invite_codes` table).
- `expires_at`: epoch seconds; the invite lives 10 minutes
  (`INVITE_CODE_TTL_SECONDS`, 86400 seconds).

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 401 | `<auth reason>` (e.g. `Missing X-User-Pubkey header`, `Invalid signature`, `User not registered`) | Missing/invalid/expired TWREQUEST headers, or an unregistered key. |
| 403 | `Only enrolled parent members may mint invites` | Registered member with no device on record (not an enrolled parent member). |
| 500 | `Internal error` | Store failure or randomness failure. |

Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.

## POST /enroll/begin

The joining device opens a pairing. Unauthenticated by design: the
device has no credentials yet, the pairing code it gets back is the
capability, and nothing is enrolled until an approver signs (see
`POST /enroll/approve`) — unless the request carries a valid
`invite_code` (see `POST /enroll/invite`), in which case the
enrollment is created already approved.

### Request

```json
{
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>",
  "display_name": "New Member",
  "device_cert": "<hex of serialized DeviceCertificate>",
  "invite_code": "<32 hex chars>"
}
```

- `member_pubkey`, `device_pubkey`: hex, 32 bytes each. Required.
- `display_name`: string. Unlike `/setup/founder`, this field is
  optional in effect: it is trimmed, and a missing, non-string, or
  empty value falls back to `"Member"`. It is the name the member is
  registered under if the pairing completes.
- `device_cert`: hex of the serialized member-signed
  `DeviceCertificate`. Required. Its `member_pubkey`/`device_pubkey`
  must equal the request's.
- `invite_code`: string, optional. An invite code minted by
  `POST /enroll/invite`. Matched case-insensitively (surrounding
  whitespace ignored), via its SHA-256. When absent or `null`,
  behavior is exactly the pre-invite flow below. When present it
  must be a valid, unexpired, unused invite: an invalid, expired,
  or used code fails the whole begin call with a 4xx (see the
  error table) and creates nothing — it never falls back silently
  to a pending pairing.

### Responses

Success, HTTP 200:

```json
{
  "status": "pending",
  "code": "<32 hex chars>",
  "expires_at": 1700000600,
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>"
}
```

- `code`: the pairing code, 16 random bytes hex-encoded (32 chars),
  shown by the joining device to the approver (typed, QR, or link).
  Only SHA-256 of the code is stored server-side; the code itself is
  returned exactly once, here.
- `expires_at`: epoch seconds; the pairing lives 600 seconds
  (`PAIRING_CODE_TTL_SECONDS`). Opening a new pairing for the same
  (member, device) pair expires any earlier still-pending one.
- `status`: `"pending"` in the ordinary flow. With a valid
  `invite_code`, the same 200 response instead has
  `"status": "approved"`: the pairing was created and completed
  in this one call, the invite was consumed (single-use), and
  the enrollment audit row records `approver_kind = "parent"`
  with `approver_member_pubkey` = the minting parent (no device
  approval signature is stored — the signed mint was the
  authorization — so `approver_device_pubkey` is NULL and
  `approval_signature` is empty, with `approval_timestamp` =
  the begin time). `GET /enroll/status?code=<pairing code>`
  then reports `"approved"` immediately, and the rest of the
  joiner flow proceeds exactly as for a parent-approved
  enrollment.

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 400 | `Invalid JSON body` | Body is not valid JSON. |
| 400 | `Missing or invalid member_pubkey` | Missing, non-hex, or not 32 bytes. |
| 400 | `Missing or invalid device_pubkey` | Missing, non-hex, or not 32 bytes. |
| 400 | `Missing device_cert` | Field missing or not a string. |
| 400 | `Invalid device_cert` | Not hex. |
| 400 | `Invalid device certificate` | Does not decode as a `DeviceCertificate`. |
| 400 | `Device certificate does not match member/device pubkey` | Certificate names different keys. |
| 400 | `Device already enrolled` | This (member, device) pair is already trusted. |
| 400 | `Device certificate rejected` | Signature/expiry verification failed when storing the pairing. |
| 400 | `Invalid invite code` | `invite_code` present but not a non-empty string, or no invite for that code. |
| 400 | `Invite code already used` | `invite_code` was already consumed by an earlier begin. |
| 400 | `Invite code expired` | `invite_code` at/past its 10-minute expiry (marked expired on this read). |
| 400 | `Enrollment could not be completed` | Invite was valid but completing the enrollment failed (e.g. certificate re-verification at completion). The invite is not consumed. |
| 500 | `Internal error` | Store failure. |

## GET /enroll/status

The joining device polls its pairing. Unauthenticated; the pairing
code is the capability.

### Request

Query parameter: `GET /enroll/status?code=<pairing code>`. The code is
matched case-insensitively (surrounding whitespace ignored), via its
SHA-256. A missing `code` parameter returns HTTP 400
`{"error": "Missing code"}`.

### Responses

Unknown code, HTTP 200 — note there are no other fields:

```json
{"status": "unknown"}
```

Known code, HTTP 200:

```json
{
  "status": "pending",
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>",
  "expires_at": 1700000600
}
```

- `status` is exactly one of:
  - `"pending"` — pairing open, not yet approved, not yet expired.
  - `"approved"` — the pairing completed (stored status `used` is
    reported as `approved`).
  - `"expired"` — the pairing passed `expires_at` unapproved (a
    pending pairing past its expiry is marked expired on read).
- `member_pubkey` / `device_pubkey`: the **joining** member and device
  keys from the pairing.
- `expires_at`: epoch seconds at which the pairing expires.

A store failure returns HTTP 500 `{"error": "Internal error"}`.

### What /enroll/status does NOT expose (approval details)

`/enroll/status` returns only the four fields above. In particular it
does **not** return, for a pending (or any) enrollment:

- the joiner's `display_name`,
- the device label,
- the device certificate or its `cert_hash`,
- the approval digest inputs beyond the two public keys.

`/enroll/status` itself never returns those details. An enrolled
approver can fetch them with the signed lookup below
(`GET /enroll/pending`); the full pairing record otherwise exists
only server-side, in the `pairing_codes` table
(`Store::pairing_get` / `PairingRecord`), where `/enroll/approve`
reads the `cert_hash` it needs.

## GET /enroll/pending

An enrolled approver looks up who is asking to join, by the pairing
code the joining phone shows them. Signed: the request carries the
approver's TWREQUEST headers (`X-User-Pubkey`, `X-Signature`,
`X-Timestamp`, member key over
`SHA256("TWREQUEST\0" || method || path || query || timestamp || pubkey)`),
exactly like other signed endpoints. Restricted to enrolled members
(a registered member with at least one device on record).

### Request

Query parameter: `GET /enroll/pending?code=<pairing code>`. The code
is matched case-insensitively (surrounding whitespace ignored), via
its SHA-256. A missing `code` parameter returns HTTP 400
`{"error": "Missing code"}`.

### Responses

Unauthenticated (missing/invalid/expired TWREQUEST headers, or an
unregistered key) returns HTTP 401 with the auth reason, e.g.
`{"error": "Missing X-User-Pubkey header"}`. A registered member with
no device on record returns HTTP 403 `{"error": "Not enrolled"}`.

Unknown code, HTTP 200 — no other fields:

```json
{"status": "unknown"}
```

Pending pairing, HTTP 200:

```json
{
  "status": "pending",
  "display_name": "Alex",
  "device_label": "Kid iPhone",
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>",
  "cert_hash": "<64 hex chars>",
  "expires_at": 1700000600
}
```

- `display_name`: the name the joiner will be registered under.
- `device_label`: the label inside the joiner's device certificate.
- `member_pubkey` / `device_pubkey`: the joining keys.
- `cert_hash`: SHA-256 of the joining device's serialized
  certificate — the value the approver signs over in
  `POST /enroll/approve`.
- `expires_at`: epoch seconds at which the pairing expires.

Already-used codes return `{"status": "approved"}` and expired codes
return `{"status": "expired"}`, with no joiner details. A store
failure returns HTTP 500 `{"error": "Internal error"}`.

## POST /enroll/presence-challenge

An enrolled parent member creates a Bluetooth presence challenge
for a pending enrollment, so the approver can prove the joining
device was physically nearby before approving. Signed: the request
carries the parent's TWREQUEST headers (`X-User-Pubkey`,
`X-Signature`, `X-Timestamp`, member key over
`SHA256("TWREQUEST\0" || method || path || query || timestamp || pubkey)`),
exactly like other signed endpoints.

Only parent members may mint. A parent is an enrolled member in
good standing, the same standing `POST /enroll/invite` and
`POST /enroll/approve`'s parent path require — a registered member
with at least one device on record.

### Request

```json
{"code": "<pairing code from /enroll/begin>"}
```

- `code` (string, required): the pairing code naming the pending
  enrollment. (`pairing_code` is accepted as an alias.)

### Behaviour

Creates a presence challenge: 32 random bytes, stored only as
SHA-256 (table `presence_challenges`), bound to that enrollment,
single-use, with a 2-minute expiry
(`PRESENCE_CHALLENGE_TTL_SECONDS` = 120 seconds). One live
challenge per enrollment: a new request replaces the old one, so
the old nonce can no longer be used.

The enrollment is bound by its canonical identifier,
`enrollment_id_bytes` = the 32-byte `code_hash` — SHA-256 of the
normalized (trimmed, lowercased) pairing-code ASCII bytes. This is
the `pairing_codes` primary key and `PairingRecord.code_hash`; the
plaintext pairing code is never stored, so it cannot be that
identifier. The same `code_hash` is used in the presence
transcript (see `POST /enroll/approve`).

### Responses

Success, HTTP 200:

```json
{"nonce": "<64 hex chars>", "expires_at": 1700000120}
```

- `nonce`: the 32-byte challenge nonce, hex-encoded (64 chars),
  shown only here. The parent passes it (e.g. over Bluetooth) to
  the joining device, which signs it (see below).
- `expires_at`: epoch seconds; the challenge lives 120 seconds.

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 400 | `Invalid JSON body` | Body is not valid JSON. |
| 400 | `Missing pairing code` | `code` missing or not a string. |
| 401 | `<auth reason>` | Missing/invalid/expired TWREQUEST headers, or an unregistered key. |
| 403 | `Only enrolled parent members may create presence challenges` | Registered member with no device on record (not an enrolled parent member). |
| 404 | `Unknown pairing code` | No pairing for this code. |
| 400 | `Pairing code already used` | The pairing already completed. |
| 400 | `Pairing code expired` | Pairing expired (at/after its `expires_at`). |
| 500 | `Internal error` | Store failure or randomness failure. |

Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.

## POST /enroll/approve

An approver completes a pairing. Unauthenticated at the transport
level; authorization is the approval signature itself plus the
approver-standing checks below. On success the member + device are
enrolled atomically (user row if new, device row active with its
certificate stored, `enrollments` audit row, pairing marked used).

### Request

```json
{
  "code": "<pairing code from /enroll/begin>",
  "timestamp": 1700000000,
  "signature": "<128 hex chars>",
  "approver_member_pubkey": "<64 hex chars>",
  "approver_device_pubkey": "<64 hex chars>"
}
```

- `code` (string, required): the pairing code.
- `timestamp` (number, required): epoch seconds the signature covers.
  Must lie within the request window at approval time: not more than
  60 seconds in the future and not more than 300 seconds in the past.
- `signature` (string, required): hex, exactly 64 bytes — Ed25519 over
  the enrollment approval digest (below).
- Exactly one approver form must be present:
  - **Parent path:** both `approver_member_pubkey` and
    `approver_device_pubkey` (hex, 32 bytes each), and no
    `recovery_pubkey`. The signature is by `approver_device_pubkey`.
  - **Recovery path:** `recovery_pubkey` (hex, 32 bytes), and neither
    approver field. The signature is by the recovery key.
- `presence_nonce` (string, optional): hex, exactly 32 bytes — the
  hex echo of the nonce issued by
  `POST /enroll/presence-challenge` for this enrollment.
- `presence_signature` (string, optional): hex, exactly 64 bytes —
  Ed25519 by the **joiner device key** over the presence transcript
  (below). When `presence_signature` is present, the node verifies
  the presence proof before approving (see "Presence proof");
  when neither presence field is present, approval works exactly
  as before (phase-1 compatibility). If either presence field is
  present, both must be present and valid. Presence proofs are
  only valid on the parent path.

The approval digest is:

```
SHA256("TWENROLLAPPROVE\0" || member_pubkey || device_pubkey
       || cert_hash || timestamp (u64 LE))
```

where `member_pubkey`/`device_pubkey` are the **joining** member and
device keys, and `cert_hash` is the SHA-256 of the joining device's
serialized certificate as defined above. The server takes all three
from the stored pairing record, never from the request body.

### Presence proof

When `presence_signature` is present, before approving the node
MUST verify all of the following; any failure is a clear 4xx, no
approval happens, and the failure is never silent:

1. A live (unexpired, unused) challenge exists for this enrollment
   whose stored SHA-256 matches `presence_nonce`.
2. The signature verifies under the **joiner device public key**
   over the presence transcript:

   ```
   SHA256("TWPRESENCE\0" || nonce_bytes || enrollment_id_bytes
          || parent_device_pubkey_bytes)
   ```

   - `nonce_bytes`: the raw 32 bytes of `presence_nonce` (hex
     decoded).
   - `enrollment_id_bytes`: the enrollment/pairing identifier as
     this codebase canonically represents it — the 32-byte
     `code_hash`, i.e. SHA-256 of the normalized (trimmed,
     lowercased) pairing-code ASCII bytes, the `pairing_codes`
     primary key (`PairingRecord.code_hash`). Chosen because the
     plaintext pairing code is never stored, so `code_hash` is
     the only enrollment identifier the node persists.
   - `parent_device_pubkey_bytes`: the 32-byte
     `approver_device_pubkey` (parent path only).

   The Ed25519 signature is over that 32-byte SHA-256 digest,
   exactly as with the other domain-separated digests in this API.

On success the challenge is consumed (marked used) so it cannot
be reused, and approval proceeds. Approvals without the presence
fields keep working exactly as before; invite-code behaviour is
unchanged.

### Approver-standing checks

Parent path, in order:

1. `approver_member_pubkey` must be a registered, active user, else
   HTTP 403 `{"error": "Approver is not an enrolled member"}`.
2. The approver device must not be revoked, else HTTP 403
   `{"error": "Approver device revoked"}`.
3. The approver device must be a currently trusted device of the
   approver (active row whose stored certificate still verifies),
   else HTTP 403 `{"error": "Approver device not trusted"}`.
4. The signature must verify against `approver_device_pubkey`, else
   HTTP 401 `{"error": "Invalid approval signature"}`.

Recovery path:

1. `recovery_pubkey` must be a registered recovery approver (e.g. the
   key stored by founding setup), else HTTP 403
   `{"error": "Unknown recovery key"}`.
2. The signature must verify against `recovery_pubkey`, else HTTP 401
   `{"error": "Invalid approval signature"}`.

### Responses

Success, HTTP 200:

```json
{
  "status": "approved",
  "member_pubkey": "<joining member, 64 hex chars>",
  "device_pubkey": "<joining device, 64 hex chars>",
  "approver": "parent"
}
```

`approver` is `"parent"` for the parent path or `"recovery"` for the
recovery path. The audit row records `approver_kind` accordingly,
plus the approver member/device keys (parent) or the recovery key
(recovery), the signature, and its timestamp.

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 400 | `Invalid JSON body` | Body is not valid JSON. |
| 400 | `Missing pairing code` | `code` missing or not a string. |
| 400 | `Missing or invalid timestamp` | `timestamp` missing or not a u64. |
| 400 | `Missing or invalid signature` | Missing, non-hex, or not 64 bytes. |
| 404 | `Unknown pairing code` | No pairing for this code (also if it vanishes before completion). |
| 400 | `Pairing code already used` | The pairing already completed. |
| 400 | `Pairing code expired` | Pairing expired (at/after `expires_at`). |
| 400 | `Approval timestamp outside window` | Outside now-300s .. now+60s. |
| 400 | `Provide approver keys or a recovery key` | Neither approver form, both forms, or a partial parent form. |
| 403 | `Approver is not an enrolled member` | Parent path: approver member not registered/active. |
| 403 | `Approver device revoked` | Parent path: approver device revoked. |
| 403 | `Approver device not trusted` | Parent path: approver device not currently trusted. |
| 403 | `Unknown recovery key` | Recovery path: key not a registered approver. |
| 401 | `Invalid approval signature` | Signature does not verify. |
| 400 | `Missing or invalid presence_nonce` | A presence field is present but `presence_nonce` is missing, non-hex, or not 32 bytes. |
| 400 | `Missing or invalid presence_signature` | A presence field is present but `presence_signature` is missing, non-hex, or not 64 bytes. |
| 400 | `Presence proof requires a parent approver` | Presence fields present on the recovery path. |
| 400 | `No live presence challenge` | No challenge was minted for this enrollment. |
| 400 | `Presence challenge already used` | The challenge was already consumed. |
| 400 | `Presence challenge expired` | Challenge at/past its 2-minute expiry. |
| 400 | `Presence nonce mismatch` | `presence_nonce` does not match the live challenge for this enrollment (includes a challenge issued for a different enrollment). |
| 401 | `Invalid presence signature` | Presence signature does not verify under the joiner device key. |
| 400 | `Enrollment could not be completed` | Stored certificate fails re-verification at completion, or another completion failure. |
| 500 | `Internal error` | Store failure. |
