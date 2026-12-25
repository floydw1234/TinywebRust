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

Five fields are required; `recovery_pubkey` is optional.

| Field | Type | Encoding / rules |
| --- | --- | --- |
| `display_name` | string | Stored trimmed; must be non-empty after trimming. |
| `device_label` | string | 1-64 characters of `[A-Za-z0-9._-]`, never `.` or `..`; must equal the `label` inside `device_cert`. |
| `member_pubkey` | string | Hex, 32 bytes (64 hex chars). The founding member's Ed25519 public key. |
| `device_pubkey` | string | Hex, 32 bytes. The first device's Ed25519 public key. |
| `device_cert` | string | Hex of the serialized `DeviceCertificate` protobuf (see "Device certificates" below). Must bind exactly `member_pubkey` + `device_pubkey`. |
| `recovery_pubkey` | string | Optional. Hex, 32 bytes. Absent → setup succeeds, no `recovery_approvers` row; valid → recorded; malformed → 400. |
| `family_id` | string | Optional, with the next two: all three or none. Hex, 32 random bytes the phone picks: the family's id (`GET`/`POST /family/id`). |
| `family_id_created_at` | number | Unix seconds the id was made. |
| `family_id_signature` | string | Hex. The founding member key's signature over the family id digest (`TWFAMILYID`), as `POST /family/id` takes it. Not by `member_pubkey`, or only some of the three → 400, and nothing is founded. |

A family founded with `family_id` has its id from the start, so it can
found or join a neighborhood at once. Without it (phones from before
family ids) the founder's phone gives the family its id with
`POST /family/id` when it next connects. The `bootstrap-founder` CLI
makes the founder's key itself, so it always founds the family with an
id.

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

`recovery_pubkey` is optional; omit it to set up with no recovery key.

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
4. `member_pubkey` and `device_pubkey` must each be hex decoding
   to exactly 32 bytes, else
   `{"error": "Missing or invalid member_pubkey"}` /
   `{"error": "Missing or invalid device_pubkey"}`.
   `recovery_pubkey`, when present, must be hex decoding to
   exactly 32 bytes, else
   `{"error": "Missing or invalid recovery_pubkey"}`; absent is
   not an error.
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
- `recovery_approvers`: one row only when `recovery_pubkey` was
  supplied, `recovery_pubkey` = the request's recovery key,
  `label = 'backup card'`; omitted → no row. This record is kept
  at setup only: the recovery key confers no approval right and
  cannot approve an enrollment (see `POST /enroll/approve`).
- `enrollments`: one audit row with `member_pubkey`, `device_pubkey`,
  `cert_hash`, `approver_kind = 'founder'`,
  `approver_member_pubkey = NULL`, `approver_device_pubkey = NULL`,
  `approval_signature` empty (zero bytes),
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

## POST /enroll/begin

The joining device opens a pairing. Unauthenticated by design: the
device has no credentials yet, the pairing code it gets back is the
capability, and nothing is enrolled until an approver signs with
a valid presence proof (see `POST /enroll/approve`).

### Request

```json
{
  "member_pubkey": "<64 hex chars>",
  "device_pubkey": "<64 hex chars>",
  "display_name": "New Member",
  "device_cert": "<hex of serialized DeviceCertificate>",
  "invite_id": "<32 lowercase hex chars>"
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
- `invite_id`: string, optional. When present it must be exactly
  32 lowercase hex chars (16 bytes); anything else in this field
  (wrong length, uppercase, non-hex, non-string) is rejected with
  HTTP 400 `{"error": "Missing or invalid invite_id"}`. The joiner
  obtains it by scanning the invite QR the parent shows ("let
  someone in": the parent generates a one-off invite id and shows
  it with the node URL; the joiner scans it and carries it here).
  It is stored on the pending enrollment and echoed back in
  `GET /enroll/pending` so the parent's app can recognize its own
  invite. It is an identifier only, never a capability: knowing
  or carrying an invite id approves nothing, and approval still
  requires the Bluetooth presence proof and the parent's tap in
  `POST /enroll/approve`. Omitting it (or sending `null`) behaves
  exactly as before.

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
- `status`: `"pending"`.

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 400 | `Invalid JSON body` | Body is not valid JSON. |
| 400 | `Missing or invalid member_pubkey` | Missing, non-hex, or not 32 bytes. |
| 400 | `Missing or invalid device_pubkey` | Missing, non-hex, or not 32 bytes. |
| 400 | `Missing or invalid invite_id` | `invite_id` present but not exactly 32 lowercase hex chars. |
| 400 | `Missing device_cert` | Field missing or not a string. |
| 400 | `Invalid device_cert` | Not hex. |
| 400 | `Invalid device certificate` | Does not decode as a `DeviceCertificate`. |
| 400 | `Device certificate does not match member/device pubkey` | Certificate names different keys. |
| 400 | `Device already enrolled` | This (member, device) pair is already trusted. |
| 400 | `Device certificate rejected` | Signature/expiry verification failed when storing the pairing. |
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

An enrolled approver looks up who is asking to join. Signed: the
request carries the approver's TWREQUEST headers (`X-User-Pubkey`,
`X-Signature`, `X-Timestamp`, and optionally `X-Nonce`), with the
member key signing
`SHA256("TWREQUEST\0" || method || path || query-if-non-empty || timestamp-literal || pubkey32 || nonce16-if-X-Nonce-present || SHA256(body))`,
exactly like other signed endpoints. `query` is included only when
non-empty, `timestamp` is the literal `X-Timestamp` header string,
the optional nonce is the 16 raw bytes of a valid `X-Nonce` header
(32 lowercase hex chars), and `SHA256(body)` is always appended —
including for empty-body GETs. Restricted to enrolled members
(a registered member with at least one device on record) — the same
authority the approve path requires, on both forms below.

### Request

Two forms, chosen by whether `code` is present:

- **By pairing code:** `GET /enroll/pending?code=<pairing code>`. The
  code is matched case-insensitively (surrounding whitespace
  ignored), via its SHA-256.
- **List:** `GET /enroll/pending` with no `code` returns every
  still-pending enrollment. An optional
  `GET /enroll/pending?invite_id=<invite id>` filters the list
  server-side to entries carrying that `invite_id`. When present,
  `invite_id` must be exactly 32 lowercase hex chars; anything else
  returns HTTP 400 `{"error": "Missing or invalid invite_id"}`.
  (In the by-code form `invite_id` is not a filter and does not
  change the lookup.)

### Responses

Unauthenticated (missing/invalid/expired TWREQUEST headers, or an
unregistered key) returns HTTP 401 with the auth reason, e.g.
`{"error": "Missing X-User-Pubkey header"}`. A registered member with
no device on record returns HTTP 403 `{"error": "Not enrolled"}`.
Both refusals apply to the list form exactly as to the by-code form.

List form, HTTP 200 — each entry has the by-code pending shape
below (`invite_id` present only when the joiner supplied one);
past-expiry pendings are marked expired and omitted, and used
pairings never appear:

```json
{
  "pending": [
    {
      "status": "pending",
      "display_name": "Alex",
      "device_label": "Kid iPhone",
      "member_pubkey": "<64 hex chars>",
      "device_pubkey": "<64 hex chars>",
      "cert_hash": "<64 hex chars>",
      "code_hash": "<64 lowercase hex chars>",
      "expires_at": 1700000600,
      "invite_id": "<32 lowercase hex chars>"
    }
  ]
}
```

With no pendings (or none matching the `invite_id` filter) the list
is empty: `{"pending": []}`.

By-code form:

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
  "code_hash": "<64 lowercase hex chars>",
  "expires_at": 1700000600,
  "invite_id": "<32 lowercase hex chars>"
}
```

- `display_name`: the name the joiner will be registered under.
- `device_label`: the label inside the joiner's device certificate.
- `member_pubkey` / `device_pubkey`: the joining keys.
- `cert_hash`: SHA-256 of the joining device's serialized
  certificate — the value the approver signs over in
  `POST /enroll/approve`.
- `code_hash`: hex of the stored pairing code hash — SHA-256 of
  the normalized (trimmed, lowercased) pairing code, the
  `pairing_codes` primary key. The raw code is never stored, so
  this is the identifier the parent app uses to name this pending
  in `POST /enroll/presence-challenge` and `POST /enroll/approve`
  (see the `code_hash` form there) without ever holding the raw
  code. Its first 8 bytes (first 16 hex chars) are also the
  Bluetooth identity token for this pending: the first 8 bytes of
  SHA256(normalized code).
- `expires_at`: epoch seconds at which the pairing expires.
- `invite_id`: present only when the joiner supplied one in
  `POST /enroll/begin` (echoed exactly as supplied); omitted when
  the begin was untagged. The parent's app matches it against the
  invite it generated to recognize its own invite in the pending
  list. Identification only, not an approval capability.

Already-used codes return `{"status": "approved"}` and expired codes
return `{"status": "expired"}`, with no joiner details. A store
failure returns HTTP 500 `{"error": "Internal error"}`.

## POST /enroll/presence-challenge

An enrolled parent member creates a Bluetooth presence challenge
for a pending enrollment, so the approver can prove the joining
device was physically nearby before approving. Signed: the request
carries the parent's TWREQUEST headers (`X-User-Pubkey`,
`X-Signature`, `X-Timestamp`, and optionally `X-Nonce`), with the
member key signing
`SHA256("TWREQUEST\0" || method || path || query-if-non-empty || timestamp-literal || pubkey32 || nonce16-if-X-Nonce-present || SHA256(body))`,
exactly like other signed endpoints. `query` is included only when
non-empty, `timestamp` is the literal `X-Timestamp` header string,
the optional nonce is the 16 raw bytes of a valid `X-Nonce` header
(32 lowercase hex chars), and `SHA256(body)` is always appended —
including for empty-body GETs.

Only approvers may mint: an active member with an admin role
(`founder` or `super_user`) and at least one currently trusted
device — the same standing `POST /enroll/approve` requires.

### Request

Exactly one of `code` or `code_hash` must be present; both or
neither is HTTP 400.

```json
{"code": "<pairing code from /enroll/begin>"}
```

or

```json
{"code_hash": "<64 lowercase hex chars from GET /enroll/pending>"}
```

- `code` (string): the pairing code naming the pending
  enrollment. (`pairing_code` is accepted as an alias for `code`.)
- `code_hash` (string): exactly 64 lowercase hex chars — the hex
  of the stored pairing code hash for the pending, as listed in
  `GET /enroll/pending`. A malformed value (wrong length,
  uppercase, non-hex, or non-string) is HTTP 400
  `{"error": "Missing or invalid code_hash"}`. Sending both
  `code` (or `pairing_code`) and `code_hash`, or neither, is
  HTTP 400
  `{"error": "Provide exactly one of code or code_hash"}`.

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
| 400 | `Missing pairing code` | `code` not a string (and no `code_hash` given). |
| 400 | `Missing or invalid code_hash` | `code_hash` present but not exactly 64 lowercase hex chars. |
| 400 | `Provide exactly one of code or code_hash` | Both `code`/`pairing_code` and `code_hash` present, or neither present. |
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

This is the only way back in. A member or device that needs to
(re)join — including a parent who lost their phone — opens a new
pairing with `POST /enroll/begin` and is approved here by an
existing parent, in person, with a presence proof. There is no
recovery-key / backup-card approval, and no external or
company-assisted path: recovery stays completely local to the
family. If no enrolled parent remains to approve, there is no
way back in by design.

### Request

```json
{
  "code": "<pairing code from /enroll/begin>",
  "timestamp": 1700000000,
  "signature": "<128 hex chars>",
  "approver_member_pubkey": "<64 hex chars>",
  "approver_device_pubkey": "<64 hex chars>",
  "presence_nonce": "<64 hex chars>",
  "presence_signature": "<128 hex chars>",
  "approval_version": 2,
  "role": "user"
}
```

(`approval_version` and `role` are optional; see the versioned
approval digest below. For a fledgling, `role` is `"fledgling"` and
`fledgling_sponsor_member_pubkey` is also required.)

(Replace `"code"` with `"code_hash": "<64 lowercase hex chars
from GET /enroll/pending>"` to identify the pending by hash.)

- Exactly one of `code` or `code_hash` must be present; both or
  neither is HTTP 400
  `{"error": "Provide exactly one of code or code_hash"}`.
  Everything else in this request is unchanged whichever form
  identifies the pending.
- `code` (string): the pairing code.
- `code_hash` (string): exactly 64 lowercase hex chars — the hex
  of the stored pairing code hash for the pending, as listed in
  `GET /enroll/pending`. A malformed value (wrong length,
  uppercase, non-hex, or non-string) is HTTP 400
  `{"error": "Missing or invalid code_hash"}`.
- `timestamp` (number, required): epoch seconds the signature covers.
  Must lie within the request window at approval time: not more than
  60 seconds in the future and not more than 300 seconds in the past.
- `signature` (string, required): hex, exactly 64 bytes — Ed25519 over
  the enrollment approval digest (below).
- The approver form must be present:
  - Both `approver_member_pubkey` and
    `approver_device_pubkey` (hex, 32 bytes each). The signature
    is by `approver_device_pubkey`. A request carrying only a
    `recovery_pubkey`, or a partial approver form, is rejected
    with `Provide approver keys`.
- `presence_nonce` (string, required): hex, exactly 32 bytes — the
  hex echo of the nonce issued by
  `POST /enroll/presence-challenge` for this enrollment.
- `presence_signature` (string, required): hex, exactly 64 bytes —
  Ed25519 by the **joiner device key** over the presence transcript
  (below). The node verifies the presence proof before approving
  (see "Presence proof"); an approval carrying neither field, or
  only one of them, is rejected.

The approval digest is versioned by the optional
`approval_version` body field (number):

- **Legacy v1** (`approval_version` absent, `null`, or `1`):

  ```
  SHA256("TWENROLLAPPROVE\0" || member_pubkey || device_pubkey
         || cert_hash || timestamp (u64 LE))
  ```

  A v1 signature does **not** bind any role or sponsor. When a v1
  signature is presented, the server ignores any `role`,
  `is_fledgling`, and `fledgling_sponsor_member_pubkey` fields in
  the body and enrolls the joiner as plain `user` with no sponsor.
  Old clients therefore keep working for plain joins; enrolling an
  admin or a fledgling requires an updated client using v2.

- **v2** (`"approval_version": 2`): the approver additionally sends
  `role` (`"user"`, `"super_user"`, or `"fledgling"`; absent means
  `"user"`) and, for `"fledgling"`,
  `fledgling_sponsor_member_pubkey` (64 hex chars). The signature is
  Ed25519 by `approver_device_pubkey` over exactly these bytes, in
  this order, with no separators or length prefixes:

  ```
  SHA256(
    "TWENROLLAPPROVE2\0"        (17 bytes: ASCII TWENROLLAPPROVE2 + 0x00)
    || member_pubkey             (32 bytes, joining member key)
    || device_pubkey             (32 bytes, joining device key)
    || cert_hash                 (32 bytes, SHA-256 of serialized cert)
    || timestamp                 (8 bytes, u64 little-endian, same value
                                  as the body's `timestamp` field)
    || role_byte                 (1 byte: 0 = user, 1 = super_user,
                                  2 = fledgling)
    || sponsor_or_zero           (32 bytes: the fledgling sponsor member
                                  pubkey when role_byte = 2, otherwise
                                  32 zero bytes)
  )
  ```

  Total preimage after the hash: 17 + 32 + 32 + 32 + 8 + 1 + 32 = 154
  bytes fed to SHA-256; the Ed25519 signature is over the resulting
  32-byte digest. When a v2 signature is presented, the enrolled
  role and sponsor come only from these signed values: changing
  `role` or `fledgling_sponsor_member_pubkey` in the body after
  signing invalidates the signature (HTTP 401). Enrolling a
  `super_user` via v2 additionally requires the approver to be the
  household **founder** (not merely an admin/super_user), else
  HTTP 403 `Only the founder may enroll a super_user` — mirroring
  `POST /family/roles`. Any other `approval_version` value is
  HTTP 400 `invalid approval_version`.

- **v3** (`"approval_version": 3`): helper membership (P3). The body
  carries `role` as in v2 plus `membership_kind` (`"resident"` or
  `"helper"`; absent means `"resident"`). A `helper` has admin
  powers in the house (setup, utility room, letting people in)
  but no bedroom or room, is not listed as living there, and is
  excluded from resident rosters, room and location listings, and
  monitoring targets. `membership_kind: "helper"` with
  `role: "fledgling"` is HTTP 400 (`helper members cannot be
  fledglings`). Helper standing requires v3: the same request at
  v1/v2 is HTTP 400 `Helper enrollment requires approval_version 3`,
  never a silent downgrade to resident. Invalid kind values are
  HTTP 400 `invalid membership_kind`. The signature is over:

  ```
  SHA256(
    "TWENROLLAPPROVE3\0"        (17 bytes: ASCII TWENROLLAPPROVE3 + 0x00)
    || member_pubkey             (32 bytes)
    || device_pubkey             (32 bytes)
    || cert_hash                 (32 bytes)
    || timestamp                 (8 bytes, u64 little-endian)
    || role_byte                 (1 byte, as v2)
    || sponsor_or_zero           (32 bytes, as v2)
    || kind_byte                 (1 byte: 0 = resident, 1 = helper)
  )
  ```

  On success the response adds `"role"` and `"membership_kind"` to
  the usual approval fields. Helpers can themselves approve
  enrollments and change roles, exactly as a `super_user` can. One
  person has one household presence: a helper in a second house is
  not a resident in the first house by virtue of that helper
  membership.

Wire and record shapes that carry the kind (for app display, P4):

- `users.membership_kind` (`TEXT NOT NULL DEFAULT 'resident'`,
  values `resident` or `helper`) on the membership record, next to
  `users.role`.
- `POST /enroll/approve` v3 body and success response carry
  `membership_kind`, as above.
- `GET /family/roles` returns `members[]` with
  `{member_pubkey, role, membership_kind}` for every active
  member (helpers included and marked), and `residents[]` with the
  same shape but helpers excluded.
- `POST /family/roles` accepts an optional `membership_kind` in
  the same body as `role`; only the founder may change it.
- `GET /users` (the resident list) excludes helpers.
- Household roster sync (`GET /sync/roster`, `users[]`) carries
  `membership_kind` on each user row; pre-P3 snapshots without the
  field parse as `resident`. Helpers replicate inside the
  household roster so every box agrees on their admin standing,
  but a neighborhood projection must include only `resident` rows:
  helper memberships never propagate to a neighborhood and never
  create a second presence of the same person (P2 seam).
- `PUT /family/visibility` and every `GET /monitoring/*` endpoint
  refuse a helper target with HTTP 403 (`Helper members cannot be
  monitoring targets`), logged on the node. Helpers are never
  scanned as monitored kids.
- `GET /locations` never returns a helper's location.

where `member_pubkey`/`device_pubkey` are the **joining** member and
device keys, and `cert_hash` is the SHA-256 of the joining device's
serialized certificate as defined above. The server takes all three
from the stored pairing record, never from the request body.

### Presence proof

Before approving, the node MUST verify all of the following;
any failure is a clear 4xx, no approval happens, and the failure
is never silent. An approval with no presence fields at all is
rejected with `Missing presence proof`:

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
     `approver_device_pubkey`.

   The Ed25519 signature is over that 32-byte SHA-256 digest,
   exactly as with the other domain-separated digests in this API.

On success the challenge is consumed (marked used) so it cannot
be reused, and approval proceeds.

### Approver-standing checks

In order:

1. `approver_member_pubkey` must be a registered, active user, else
   HTTP 403 `{"error": "Approver is not an enrolled member"}`.
2. The approver device must not be revoked, else HTTP 403
   `{"error": "Approver device revoked"}`.
3. The approver device must be a currently trusted device of the
   approver (active row whose stored certificate still verifies),
   else HTTP 403 `{"error": "Approver device not trusted"}`.
4. The signature must verify against `approver_device_pubkey`, else
   HTTP 401 `{"error": "Invalid approval signature"}`.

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

`approver` is always `"parent"`. The audit row records
`approver_kind = 'parent'`, plus the approver member/device keys,
the signature, and its timestamp.

Errors (all `{"error": ...}`):

| HTTP | Message | Cause |
| --- | --- | --- |
| 400 | `Invalid JSON body` | Body is not valid JSON. |
| 400 | `Missing pairing code` | `code` not a string (and no `code_hash` given). |
| 400 | `Missing or invalid code_hash` | `code_hash` present but not exactly 64 lowercase hex chars. |
| 400 | `Provide exactly one of code or code_hash` | Both `code` and `code_hash` present, or neither present. |
| 400 | `Missing or invalid timestamp` | `timestamp` missing or not a u64. |
| 400 | `Missing or invalid signature` | Missing, non-hex, or not 64 bytes. |
| 404 | `Unknown pairing code` | No pairing for this code (also if it vanishes before completion). |
| 400 | `Pairing code already used` | The pairing already completed. |
| 400 | `Pairing code expired` | Pairing expired (at/after `expires_at`). |
| 400 | `Approval timestamp outside window` | Outside now-300s .. now+60s. |
| 400 | `Provide approver keys` | Approver form missing or partial, including a recovery-only (`recovery_pubkey`) body. |
| 403 | `Approver is not an enrolled member` | Approver member not registered/active. |
| 403 | `Approver device revoked` | Approver device revoked. |
| 403 | `Approver device not trusted` | Approver device not currently trusted. |
| 403 | `Only the founder may enroll a super_user` | A v2 approval signing `role: "super_user"` by an approver who is an admin but not the founder. |
| 400 | `invalid approval_version` | `approval_version` is present but not `1`, `2`, or `3`. |
| 400 | `Helper enrollment requires approval_version 3` | `membership_kind: "helper"` at v1/v2. |
| 400 | `invalid membership_kind` | Unknown `membership_kind` value. |
| 400 | `invalid role` | A v2 approval carries an unknown `role` value. |
| 401 | `Invalid approval signature` | Signature does not verify (for v2, including a body `role`/sponsor that differs from what was signed). |
| 400 | `Missing presence proof` | Neither `presence_nonce` nor `presence_signature` is present. |
| 400 | `Missing or invalid presence_nonce` | A presence field is present but `presence_nonce` is missing, non-hex, or not 32 bytes. |
| 400 | `Missing or invalid presence_signature` | A presence field is present but `presence_signature` is missing, non-hex, or not 64 bytes. |
| 400 | `No live presence challenge` | No challenge was minted for this enrollment. |
| 400 | `Presence challenge already used` | The challenge was already consumed. |
| 400 | `Presence challenge expired` | Challenge at/past its 2-minute expiry. |
| 400 | `Presence nonce mismatch` | `presence_nonce` does not match the live challenge for this enrollment (includes a challenge issued for a different enrollment). |
| 401 | `Invalid presence signature` | Presence signature does not verify under the joiner device key. |
| 400 | `Enrollment could not be completed` | Stored certificate fails re-verification at completion, or another completion failure. |
| 500 | `Internal error` | Store failure. |

## Member locations

A member may publish their current location to the family box.
Per-person opt-in lives on the member's phone; the box simply
stores the newest signed update per member. Locations live only
on the family box — nothing about this feature phones home
anywhere else.

V1 is current location + freshness only. There is **no history**:
the store keeps only the newest record per member (a rebuildable
projection of the envelope store, like message reactions), never
an append-only trail.

### The record

Locations are a signed content type, submitted through the
generic content path (below) — there is no location-specific
submit endpoint. The content type is pinned:

```
CONTENT_MEMBER_LOCATION = 164
```

(next free value after `CONTENT_MESSAGE_REACTION` = 163; the
phone apps depend on this exact number.)

The record is the `MemberLocation` protobuf message
(`content.proto`):

| Field | Number | Type | Meaning |
| --- | --- | --- | --- |
| `latitude` | 1 | double | Degrees, -90..90. Meaningless when `sharing_off`. |
| `longitude` | 2 | double | Degrees, -180..180. Meaningless when `sharing_off`. |
| `accuracy` | 3 | double | Accuracy radius in meters. Meaningless when `sharing_off`. |
| `updated_at` | 4 | uint64 | Seconds since epoch; the version clock. |
| `actor_member_pubkey` | 5 | bytes (32) | The publishing member. |
| `actor_device_pubkey` | 6 | bytes (32) | That member's device; the signer. |
| `signature` | 7 | bytes (64) | Ed25519 by the actor device key, over the digest below. |
| `sharing_off` | 8 | bool | Tombstone: this member shares nothing. Coordinates are meaningless. |

The signature is Ed25519 by the actor device key over:

```
SHA256("TWLOC\0"
       || latitude   (f64 LE, 8 bytes)
       || longitude  (f64 LE, 8 bytes)
       || accuracy   (f64 LE, 8 bytes)
       || updated_at (u64 LE, 8 bytes)
       || actor_member_pubkey (32 bytes)
       || actor_device_pubkey (32 bytes)
       || sharing_off (1 byte: 0 or 1))
```

in exactly that order. The `signature` field itself is excluded.
Every field is fixed-size, so no length prefixes appear (the same
convention `reaction_digest` uses: length prefixes only for its
string fields). This holds for tombstones too: the (meaningless)
coordinate values a tombstone carries are still hashed. The
implementation is `location_digest` in `rust/src/locations.rs`;
the apps must reproduce it byte for byte.

### Envelope

The record rides in the clear as the payload of a
`CONTENT_MEMBER_LOCATION` (164) envelope — signed but **not**
encrypted, the same deliberate choice as calendar events and
reactions. The envelope has a zero-filled 24-byte payload nonce,
no key wraps, no recipients and no group; the ephemeral key and
the header sender are the actor device key, and the header
timestamp is the record's `updated_at`. Build one with
`locations::build_location_envelope` (it fills in the actor
fields and computes both signatures).

### Authorization and versioning

- The actor must be the member themselves: a member publishes
  only their own location. The acting device must be an
  enrolled, currently trusted device of that member — a device
  is only ever trusted for its own member, so a record naming
  someone else as the actor is rejected even when every
  signature on it verifies. On `POST /content/submit` the
  record's actor must additionally equal the request's
  authenticated member.
- Per member, the version with the greatest `updated_at` wins.
  An older version is rejected as stale; a different payload at
  the same `updated_at` is rejected as a conflict (the identical
  payload at the same clock is a re-arrival and is accepted).
  Tombstones take part in the rule like any other version, so a
  fix older than a tombstone cannot resurrect a member who
  stopped sharing.
- On a live (non-tombstone) update the coordinates must be a
  real fix: finite latitude in -90..90, finite longitude in
  -180..180, finite non-negative accuracy.

### POST /content/submit (content type 164)

Submits one location version. Authenticated (TWREQUEST headers,
as on other signed endpoints). The body is the serialized
`Envelope` protobuf described above.

Success is HTTP 202 `{"status": "accepted"}` (or
`{"status": "duplicate"}` for a byte-identical re-submission).
The stored envelope is folded into the locations projection
before the reply, so a following `GET /locations` already
reflects it.

Errors (all `{"error": ...}`):

| HTTP | Cause |
| --- | --- |
| 400 | Empty/oversize body, body is not an `Envelope`, envelope validation fails (including a bad envelope signature), or the content type is not accepted on this path. |
| 401 | Missing/invalid/expired TWREQUEST auth headers, or an unregistered key. |
| 403 | `Member location rejected: <reason>` — bad record signature, actor device not enrolled/trusted, stale or conflicting version, invalid coordinates — or the record's actor is not the requesting member. |
| 500 | Store failure. |

Gossip ingest applies the same verification
(`locations::verify_location_envelope`) to location envelopes
relayed from peer nodes.

### GET /locations

Returns the current location per member. Authenticated:
any household member may read it (the same household visibility
events and reactions have); unauthenticated requests return
HTTP 401.

No parameters. Success, HTTP 200:

```json
{
  "locations": [
    {
      "member_pubkey": "<64 hex chars>",
      "latitude": 39.7392,
      "longitude": -104.9903,
      "accuracy": 12.5,
      "updated_at": 1700000100
    }
  ],
  "count": 1
}
```

- `member_pubkey`: hex, 32 bytes — the publishing member.
- `latitude` / `longitude`: degrees (JSON numbers).
- `accuracy`: accuracy radius in meters (JSON number).
- `updated_at`: epoch seconds of the held version — the
  freshness signal; clients decide staleness from it.
- `count`: the number of entries in `locations`.

Entries are ordered by member pubkey. Members with no record,
and members whose newest version is a `sharing_off` tombstone,
are **absent** — there is no entry (not even a null one) for a
member who is not sharing. A store failure returns HTTP 500
`{"error": "Store error"}`. Wrong-method requests return
HTTP 405 `{"error": "Method Not Allowed"}`.

## Blob transfer and household config (Phase D1)

Blobs are content-addressed ciphertext: `id = SHA-256(ciphertext)`.
The bytes move out of band over HTTP — never through gossip.
The node stores ciphertext only and can never read family
files. A signed announcement (content type 165, below) makes a
blob findable; the envelope store is the source of truth and
the SQLite `blobs` table is a rebuildable projection of it.

### Blob announcement (content type 165)

`CONTENT_BLOB_ANNOUNCEMENT = 165`, payload message
`BlobAnnouncement` (in `content.proto`), carried in the clear
in its envelope (signed, not payload-encrypted — see the
record comment in `content.proto` and `rust/src/blobs.rs`).
Submit it with `POST /content/submit` exactly like the other
versioned records. A `deleted = true` version is the
tombstone: it may be issued by the sender or by a recorded
parent of the sender, and submitting it sweeps the blob's
byte file from the node.

### PUT /blobs/:id

Upload the ciphertext whose SHA-256 is `:id` (lowercase hex).
Authenticated as any member endpoint; the caller must be an
enrolled member. The node verifies the received bytes hash to
`:id` and their length equals the announced `size`. Refusals
(all logged): `404` no live announcement; `400` hash or size
mismatch; `413` body over the 2 GiB cap; `409` the id already
holds different bytes. Re-uploading identical bytes is
idempotent (`200 {"status":"stored","blob_id":...,"size":n}`).

### GET /blobs/:id

Download the ciphertext byte-exact. Authenticated; enrolled
members only. Unknown, tombstoned, or announced-but-not-yet-
uploaded ids return `404`. Success is `200` with
`Content-Type: application/octet-stream`. The node cannot tell
whether the caller can decrypt; possession of a key wrap is
the gate, as with messages.

### GET /household/config

Returns the family's enabled Apps. Authenticated; any
enrolled member may read it. Success, HTTP 200:

```json
{"enabled_apps": ["messages", "calendar", "photos", "location", "files"]}
```

That list is the store default (every base App enabled) until
a parent replaces it. Both phone apps consume this contract:
a failure/404 means "show all Apps with a visible warning" on
their side, so a correct 200 matters.

### POST /household/config

Parent-only replacement of the enabled-Apps list (a household
admin: `founder` or `super_user` assigned role).
Authenticated; non-parents get `403`. Body:

```json
{"enabled_apps": ["messages", "photos"]}
```

Success is `200` with the stored list, which later
`GET /household/config` calls return verbatim.

## Watch library (family video library, server half)

No transcoding anywhere: what the box stores is exactly what
it serves, byte for byte. Library media is stored as the raw
file bytes (a library blob's content IS the file, e.g. the
MP4), readable on the family's own box. The five-format rule
(MP4 H.264+AAC faststart, MP3, M4A, JPEG, PNG) is a conversion
target enforced by the adding client at add time; the server
records the declared format and serves bytes without
inspecting media formats. V1: every enrolled member sees the
whole library.

### Library media upload

Reuse the blob machinery with a library announcement:
`BlobAnnouncement` (content type 165) with `library = true`
(field 16). A library announcement carries no key wraps and
no group/session reference (and must not); encrypted
chat/file announcements are unchanged and still require wraps
or a session. Upload the raw file bytes with
`PUT /blobs/:id` where `id = SHA-256(file bytes)`; the usual
hash/size checks apply. Then create the library item (below);
creation is refused when the node does not hold the media
blob (no live announcement, or bytes not yet uploaded).

### Library item (content type 166)

`CONTENT_WATCH_LIBRARY_ITEM = 166`, payload message
`WatchLibraryItem` (`content.proto`), carried in the clear in
its envelope (signed, not payload-encrypted). Submit with
`POST /content/submit`. Fields: `item_id` (16-byte stable id,
hex in JSON), `title`, `kind` (`movie`|`episode`),
`show_title` (empty for movies), `season`/`episode` (0 for
movies), `runtime_seconds`, `media_blob_id` (32-byte blob id,
hex), `poster_blob_id` (32 bytes or empty), `format`
(declared, e.g. `mp4`), `added_by_member_pubkey` /
`added_by_device_pubkey`, `created_at`, `updated_at` (version
clock), `deleted` (tombstone), `signature`, and
`actor_member_pubkey` / `actor_device_pubkey` (issuer of this
version; must be the adder). Newest `updated_at` per item
wins; a tombstoned item leaves the listing.

Digest: `SHA256("TWWATCH\0" || item_id raw || title lp ||
kind lp || show_title lp || season u32LE || episode u32LE ||
runtime_seconds u64LE || media_blob_id raw || poster_blob_id
raw || format lp || added_by_member raw || added_by_device
raw || created_at u64LE || updated_at u64LE || deleted byte ||
actor_member raw || actor_device raw)`, where `lp` is a
u32LE length prefix plus bytes. Signed by the actor device.

### GET /watch/items

Enrolled members only. Returns current (non-tombstoned)
items ordered by `created_at`, then `item_id`:

```json
{"items": [{"item_id": "…", "title": "…", "kind": "movie",
"show_title": "", "season": 0, "episode": 0,
"runtime_seconds": 3600, "media_blob_id": "…",
"poster_blob_id": "", "format": "mp4",
"added_by_member_pubkey": "…", "added_by_device_pubkey": "…",
"created_at": 1700000000, "updated_at": 1700000000}],
"count": 1}
```

All ids/pubkeys are lowercase hex; `poster_blob_id` is `""`
when the item has no poster.

### Range streaming: GET /blobs/:id

`GET /blobs/:id` supports HTTP `Range` for library media (and
in fact all blobs). A satisfiable single range returns `206`
with `Content-Range: bytes <s>-<e>/<len>` and
`Accept-Ranges: bytes` (prefix `bytes=0-99`, open-ended
`bytes=100-`, and suffix `bytes=-100` forms; ends clamp to the
file). An unsatisfiable range returns `416` with
`Content-Range: bytes */<len>`. An invalid or multi-range
header is ignored and the full body is returned with `200`.
Every success includes `Accept-Ranges: bytes`. For library
media the `Content-Type` comes from the item's declared
format: `mp4`→`video/mp4`, `mp3`→`audio/mpeg`,
`m4a`→`audio/mp4`, `jpeg`→`image/jpeg`, `png`→`image/png`;
other blobs stay `application/octet-stream`.

### Resume progress (content type 167)

`CONTENT_WATCH_PROGRESS = 167`, payload message
`WatchProgress` (`content.proto`), in the clear, signed by
the member's own device. Submit with `POST /content/submit`.
Fields: `item_id`, `position_seconds`, `watched`,
`updated_at` (version clock), `actor_member_pubkey`,
`actor_device_pubkey`, `signature`. Newest per
(member, item) wins.

Digest: `SHA256("TWPROG\0" || item_id raw ||
position_seconds u64LE || watched byte || updated_at u64LE ||
actor_member raw || actor_device raw)`, signed by the actor
device.

### GET /watch/progress

Enrolled members only. Returns ONLY the authenticated
member's own progress rows:

```json
{"progress": [{"item_id": "…", "member_pubkey": "…",
"position_seconds": 42, "watched": true,
"updated_at": 1700000000}], "count": 1}
```

### Stream tokens for media playback

Signed member headers expire within about a minute, but a
video player (AVPlayer, a `<video>` tag) cannot sign
requests and a movie runs far past any window. The flow:
the signed app calls `POST /watch/stream-token` once, then
hands the player a blob URL carrying the token.

#### POST /watch/stream-token

Authenticated like other member endpoints (signed
TWREQUEST headers; the caller must be an enrolled member).
Unauthenticated requests return `401`.

Request body:

```json
{"blob_id": "<64 hex chars>"}
```

The blob must be one the caller may stream: it must exist,
be uploaded, and have a live (non-tombstoned) announcement.
Library media and poster blobs qualify, as does any other
blob satisfying those three conditions. Unknown,
tombstoned, or announced-but-not-yet-uploaded blobs return
`404`. A missing or non-hex `blob_id` returns `400`.

Success, HTTP 200:

```json
{"stream_token": "<64 hex chars>", "expires_at": 1700021600}
```

- `stream_token`: 32 random bytes, hex-encoded (64 chars).
  Shown only here; treat it as a credential.
- `expires_at`: epoch seconds; the token lives 6 hours
  (`STREAM_TOKEN_TTL_SECONDS` = 21600) from issue.

Only SHA-256 of the raw 32 token bytes is stored
server-side (table `stream_tokens`, with the issuing
member pubkey, the blob id, and the expiry), so tokens
survive a node restart within their TTL and a database
leak does not leak usable tokens.

#### Playback: GET /blobs/:id?stream_token=<token>

```text
GET /blobs/<blob id>?stream_token=<stream_token>
```

When the normal auth headers are absent, the
`stream_token` query parameter authenticates the request
as the issuing member **for that blob only**: the SHA-256
of the presented token must match a stored token, the
token must not be expired, and the token's blob id must
equal `:id`. Any mismatch, expiry, or unknown/malformed
token returns `401`. Range behavior is unchanged (see
"Range streaming" above), so players can seek with
`Range` headers exactly as with signed requests.

When signed headers are present they decide as usual and
the parameter is ignored. A stream token never authorizes
any other endpoint or any other blob: presenting one to
e.g. `GET /watch/items` still returns `401`. Expired
tokens are refused and swept lazily on lookup; no
background cleanup runs.

## Call signaling (Calls C1)

Phones swap small signed setup notes through the box
(invite / accept / decline / end / ICE candidate). Media is
WebRTC, direct between the two ends, DTLS-SRTP encrypted,
with the DTLS fingerprint carried inside the signed notes
so the media path is bound to the family keys. The box
never sees media. Nothing is recorded or stored as
content — signals are transient relay traffic. Ringing
(about 30 s, then the caller gives up and sends `end`) and
busy handling (a client already in a call declines new
invites) are client behaviors; the server just relays
signals.

### Call signal record (content type 168)

`CONTENT_CALL_SIGNAL = 168`, payload message `CallSignal`
(`content.proto`), carried in the clear in its envelope
(signed, not payload-encrypted — the events/reactions
precedent). Submit with `POST /content/submit`. Fields:
`call_id` (16-byte stable per-call id, hex in JSON),
`kind` (`invite`|`accept`|`decline`|`end`|`candidate`),
`from_member_pubkey` / `from_device_pubkey`,
`to_member_pubkey` / `to_device_pubkey`,
`media_fingerprint` (DTLS fingerprint string; may be empty
on non-invite/accept), `payload` (SDP for invite/accept,
one ICE candidate JSON for candidate, empty otherwise),
`created_at`, `signature`. The envelope has a zero-filled
24-byte payload nonce, no key wraps, no recipients and no
group; the ephemeral key and the header sender are the
from device key, and the header timestamp is the record's
`created_at`. There is no version rule: every signal is a
distinct note, delivered oldest first. Invite/accept must
carry a non-empty SDP payload and candidate a non-empty
candidate JSON; the node passes payload bytes through
without inspecting them.

Digest: `SHA256("TWCALL\0" || call_id raw || kind lp ||
from_member raw || from_device raw || to_member raw ||
to_device raw || media_fingerprint lp || payload lp ||
created_at u64LE)`, where `lp` is a u32LE length prefix
plus bytes. Signed by the from device key; the signature
field itself is excluded. The implementation is
`call_signal_digest` in `rust/src/calls.rs`; the apps must
reproduce it byte for byte.

Authorization: the sender must be a registered member
signing with an enrolled, currently trusted device of
that member, and on `POST /content/submit` the record's
from member must equal the request's authenticated
member. The addressee must likewise be a registered
member with the addressed device enrolled and trusted.
A bad record or envelope signature, an unknown kind, or
an unenrolled sender/addressee device is refused (`403`
on submit; envelope-validation failures are `400`).

Retention: signals are relay traffic, not content. Call
envelopes are stored with a short expiry (`created_at` +
`CALL_SIGNAL_RETENTION_SECONDS` = 3600 s) and projection
rows past the same horizon are pruned, so the box holds
no call history. Signals never appear in any content
listing (`GET /content/recent` never returns them, even
when content type 168 is asked for by name).

### POST /content/submit (content type 168)

Submits one call signal. Authenticated (TWREQUEST
headers, as on other signed endpoints). The body is the
serialized `Envelope` protobuf described above.

Success is HTTP 202 `{"status": "accepted"}` (or
`{"status": "duplicate"}` for a byte-identical
re-submission). The stored envelope is folded into the
call-signals projection before the reply, so a following
`GET /calls/signals` already reflects it.

### GET /calls/signals

Returns the signals addressed to the caller's device.
Authenticated: any enrolled member may call it (TWREQUEST
headers); unauthenticated requests return HTTP 401. A
member can only ever receive their own signals: the
result is exactly the signals whose `to_member` is the
authenticated member and whose `to_device` is one of
that member's enrolled devices (the node's device
registry resolves the caller to their device(s)).

Query parameter: `since` (unix seconds; default 0; a
non-numeric value returns HTTP 400 `{"error": "Invalid
since"}`). Only signals with `created_at > since` are
returned, oldest first. Success, HTTP 200:

```json
{
  "signals": [
    {
      "call_id": "<32 hex chars>",
      "kind": "invite",
      "from_member_pubkey": "<64 hex chars>",
      "from_device_pubkey": "<64 hex chars>",
      "media_fingerprint": "AA:BB:…",
      "payload": "v=0 …",
      "created_at": 1700000000
    }
  ],
  "count": 1
}
```

- `call_id`: hex, 16 bytes — the per-call id.
- `kind`: `invite`|`accept`|`decline`|`end`|`candidate`.
- `from_member_pubkey` / `from_device_pubkey`: hex, 32
  bytes each — who sent the signal.
- `media_fingerprint`: the sender's DTLS fingerprint
  (may be empty on non-invite/accept signals).
- `payload`: SDP for invite/accept, one ICE candidate
  JSON for candidate, empty otherwise — passed through
  untouched.
- `created_at`: epoch seconds.
- `count`: the number of entries in `signals`.

A store failure returns HTTP 500 `{"error": "Store
error"}`. Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.

## Missed-call notes (sticky note in the callee's room)

When a call is missed, the caller leaves a sticky note in
the callee's room. The caller may attach a voice note; a
note with no voice fields is a plain missed-call note.

### Missed-call note record (content type 172)

`CONTENT_MISSED_CALL_NOTE = 172` (next free value after
`CONTENT_COUCH_CHAT` = 171), payload message
`MissedCallNote` (`content.proto`), carried in the clear in
its envelope (signed, not payload-encrypted — the
events/reactions precedent). Submit with
`POST /content/submit`. Build envelopes with
`missed::build_missed_note_envelope` (it fills in the caller
fields and computes both signatures). Gossip ingest applies
the same verification
(`missed::verify_missed_note_envelope`). Every note is a
distinct record (one per missed call); there is no version
rule. Notes are sticky: they are kept, never pruned.

| Field | Number | Type | Meaning |
| --- | --- | --- | --- |
| `call_id` | 1 | bytes (16) | Stable per-call id. |
| `caller_member_pubkey` | 2 | bytes (32) | Calling member. |
| `caller_device_pubkey` | 3 | bytes (32) | Calling device; the signer. |
| `callee_member_pubkey` | 4 | bytes (32) | Called member (the addressee). |
| `created_at` | 5 | uint64 | Seconds since epoch. |
| `voice_blob_id` | 6 | bytes (32) or empty | Voice-note blob id; empty = no voice note. |
| `voice_duration_seconds` | 7 | uint64 | Voice-note duration in seconds; 0 when no voice note. |
| `voice_format` | 8 | string | Voice format, e.g. `"m4a"`; `""` when no voice note. |
| `signature` | 9 | bytes (64) | Ed25519 by the caller device key, over the digest below. |

The voice triple (fields 6-8) is optional as a group: either
`voice_blob_id` names a 32-byte blob (with its duration and
format), or all three are empty/zero for a plain missed-call
note. A duration or format without a blob id is rejected.
The envelope has a zero-filled 24-byte payload nonce, no key
wraps, no recipients and no group; the ephemeral key and the
header sender are the caller device key, and the header
timestamp is the record's `created_at`.

Digest (the `signature` field itself is excluded; `lp` is a
u32 LE length prefix plus bytes):

```
SHA256("TWMISS\0"
       || call_id (raw 16 bytes)
       || caller_member_pubkey (32 bytes)
       || caller_device_pubkey (32 bytes)
       || callee_member_pubkey (32 bytes)
       || created_at (u64 LE)
       || voice_blob_id (lp)
       || voice_duration_seconds (u64 LE)
       || voice_format (lp: u32 LE length + UTF-8 bytes))
```

in exactly that order. The implementation is
`missed_note_digest` in `rust/src/missed.rs`; the apps must
reproduce it byte for byte.

Authorization: the caller must be a registered member
signing with an enrolled, currently trusted device of that
member, and on `POST /content/submit` the record's caller
member must equal the request's authenticated member. The
callee must likewise be a registered member. A bad record
or envelope signature or an unenrolled caller device is
refused (`403` on submit; envelope-validation failures are
`400`). Success is HTTP 202 `{"status": "accepted"}` (or
`{"status": "duplicate"}` for a byte-identical
re-submission), and the stored envelope is folded into the
missed-notes projection before the reply, so a following
`GET /missed-notes` already reflects it.

### GET /missed-notes

Returns the missed-call notes addressed to the caller (as
callee), newest first. Authenticated: any enrolled member
may call it (TWREQUEST headers); unauthenticated requests
return HTTP 401 and registered-but-not-enrolled members
HTTP 403. A member can only ever receive their own notes:
the result is exactly the notes whose
`callee_member_pubkey` is the authenticated member — the
caller of those calls therefore sees none of them here.

Query parameter: `since` (unix seconds; default 0; a
non-numeric value returns HTTP 400 `{"error": "Invalid
since"}`). Only notes with `created_at > since` are
returned, newest first. Success, HTTP 200:

```json
{
  "notes": [
    {
      "call_id": "<32 hex chars>",
      "caller_member_pubkey": "<64 hex chars>",
      "caller_device_pubkey": "<64 hex chars>",
      "callee_member_pubkey": "<64 hex chars>",
      "created_at": 1700000000,
      "voice_blob_id": "<64 hex chars>",
      "voice_duration_seconds": 12,
      "voice_format": "m4a"
    }
  ],
  "count": 1
}
```

- `call_id`: hex, 16 bytes — the per-call id.
- `caller_member_pubkey` / `caller_device_pubkey`: hex, 32
  bytes each — who called (and signed).
- `callee_member_pubkey`: hex, 32 bytes — the authenticated
  member the notes are addressed to.
- `created_at`: epoch seconds.
- `voice_blob_id`: hex, 32 bytes, when a voice note is
  attached; `""` for a plain missed-call note (with
  `voice_duration_seconds` 0 and `voice_format` `""`).
- `voice_duration_seconds`: voice-note duration in seconds.
- `voice_format`: declared voice format, e.g. `"m4a"`.
- `count`: the number of entries in `notes`.

A store failure returns HTTP 500 `{"error": "Store
error"}`. Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.

## Push wake-ups (while the app is closed)

A closed phone app can only be woken by Apple/Google push.
The hosted control plane (`POST /v1/wake` on
`https://tinyweb.win`) holds the APNs/FCM sender credentials.
The family box holds each enrolled device's push token and
asks the control plane to wake a member's devices: with a
`call` when someone rings them, and with a `notice` for
anything else they want to hear of. A push says only which of
the two it is. What happened stays on the box, and the phone
asks for it (`POST /push/notices`). A box can only wake its
own family's tokens, because only enrolled devices can
register tokens here. A neighborhood holds no tokens: it asks
its families' boxes to notify their own people, and every
`/push/` endpoint answers 404 there.

Tokens are stored in the `push_tokens` table
(`member_pubkey`, `device_pubkey`, `platform`, `token`,
`environment`, `updated_at`; primary key
`(device_pubkey, platform)`).

### POST /push/register

Registers the caller's own push token. Authenticated like
the other member endpoints (TWREQUEST headers,
`X-User-Pubkey` / `X-Signature` / `X-Timestamp`, signed by
the member key) and gated on enrollment: unauthenticated
callers return HTTP 401, and a registered member with no
enrolled device returns HTTP 403 `{"error": "Not enrolled"}`.

Request body (JSON):

```json
{"platform": "apns", "token": "<device push token>", "environment": "sandbox"}
```

- `platform` (required): `apns`, `apns-alert` or `fcm`. An
  iPhone has two tokens and registers both: `apns` is its
  PushKit (VoIP) token, which iOS makes ring as a call every
  time, so only calls are sent to it; `apns-alert` is its
  ordinary notification token, which only notices are sent to.
  An Android phone has one, `fcm`, for both.
- `token` (required): the device push token; must be
  non-empty.
- `environment` (optional): `sandbox` or `production`;
  defaults to `sandbox`.
- `device_pubkey` (optional, 64 hex chars): which of the
  caller's devices this token belongs to. It must be an
  enrolled, currently trusted device of the caller (HTTP
  403 otherwise). When omitted, the caller's sole enrolled
  device is used; a caller with several enrolled devices
  must name one (HTTP 400 when omitted).

Invalid platform/environment, an empty or missing token,
and a malformed `device_pubkey` return HTTP 400.
Registration upserts on `(device_pubkey, platform)`: a
re-registration replaces the stored token and environment.
Success, HTTP 200:

```json
{"status": "registered", "platform": "apns", "environment": "sandbox", "device_pubkey": "<64 hex chars>"}
```

Registrations are logged with the token's 8-char prefix
only, never the full token.

### POST /push/unregister

Deletes the caller's push token row. Same authentication
and enrollment gate as register. Request body (JSON):
`{"platform": "apns"}` (`device_pubkey` optional, resolved
exactly as in register). An invalid platform returns HTTP
400. Success, HTTP 200 (deleting a row that does not exist
is still a success):

```json
{"status": "unregistered", "platform": "apns", "deleted": true}
```

### POST /push/notices

What happened for the caller, in the words their phone shows.
Same authentication and enrollment gate as register. Request
body (JSON): `{"after": 41}`, the `latest` of the phone's
previous answer, or `{}` the first time. Success, HTTP 200:

```json
{"latest": 43, "notices": [{"id": 43, "title": "Maple Street", "text": "New message from a neighbor", "created_at": 1766500000}]}
```

- `notices`: oldest first, at most the newest fifty. `title`
  is the family's name, or the neighborhood's when it happened
  there.
- `latest`: what to send as `after` next time.
- Without `after`, or with a number this box never gave out
  (the box was reset), the answer covers the last hour.
- What is returned here is not pushed again. The box forgets
  a notice after 24 hours.

A malformed body returns HTTP 400.

### When a phone is woken

Notices: what a person hears of, and whether at once, is
decided by their `/push/controls`. `instant` wakes their
phones right away. `digest`, and an `instant` whose wake did
not get out, waits for the next 15-minute round, which sends
one wake for everything waiting. Nobody is woken for a notice
in their quiet hours.

Calls: when `POST /content/submit` accepts a call signal
(content type 168) whose kind is `invite`, after the signal
is stored the node rings the addressed member's phones.

Either way it is one POST per token to the wake URL, with
header `X-Tinyweb-Wake-Secret: <secret>` and JSON body
`{"kind": "call"|"notice", "platform": ..., "token": ...,
"environment": ...}`. A call goes to `apns` and `fcm` tokens,
a notice to `apns-alert` and `fcm` tokens.
Non-invite signals (`accept`, `decline`, `end`,
`candidate`) never wake. If the wake response says
`{"dead": true}`, that token row is deleted. Any other
refusal (a non-2xx answer) counts as not sent. Wake-ups are
fire-and-forget: the HTTP call runs off the request path on
a spawned thread, outcomes are logged with a `push:`
prefix (token prefixes only), and a wake failure never
affects the signal submit's response.

Configuration (environment variables):

- `TINYWEB_WAKE_URL`: wake endpoint; default
  `https://tinyweb.win/v1/wake`.
- `TINYWEB_WAKE_SECRET`: shared secret sent as
  `X-Tinyweb-Wake-Secret`; no default. When unset, wake-ups
  are disabled and the node logs one plain line at startup
  saying so; the registration endpoints above still work.

## Watch Together (living-room TV)

The living room has ONE TV. Three signed record types model
it, all in the house style of events (162), reactions (163),
locations (164), watch items/progress (166/167) and call
signals (168): a protobuf payload in a clear envelope —
signed, NOT encrypted; an Ed25519 device signature over a
SHA256 digest with a domain prefix; submission via
`POST /content/submit`; and a version clock of `updated_at`
unix seconds where a strictly greater clock wins and a stale
version is rejected with the same error shape as watch
progress (`403` on submit, `TV state rejected: stale tv
version: …` / `Couch seat rejected: stale tv version: …`).
Every record rides in the clear as its envelope payload with
a zero-filled 24-byte payload nonce, no key wraps, no
recipients and no group; the ephemeral key and the header
sender are the actor device key. For TV state and couch
seats the header timestamp is the record's `updated_at` (its
version clock); for couch chat it is the record's
`created_at`. Build envelopes with
`tv::build_tv_state_envelope`,
`tv::build_couch_seat_envelope` and
`tv::build_couch_chat_envelope` (they fill in the actor
fields and compute both signatures). Gossip ingest applies
the same verification (`tv::verify_tv_state_envelope`,
`tv::verify_couch_seat_envelope`,
`tv::verify_couch_chat_envelope`) to relayed envelopes. On
`POST /content/submit` the record's actor must equal the
request's authenticated member. A bad record or envelope
signature, an unenrolled actor device, a stale version, a
control-authority violation, or an invalid field is refused
with HTTP 403 (`<record> rejected: <reason>`); envelope
validation failures are 400. Success is HTTP 202
`{"status": "accepted"}` (or `{"status": "duplicate"}` for a
byte-identical re-submission), and the stored envelope is
folded into the tv/couch projection before the reply, so a
following read already reflects it.

### How "parent" is determined

TV control authority (below) uses the same admin
determination the node already uses for parent-only
household config (`POST /household/config`):
`Store::is_household_parent` — a member is a household
parent (admin) iff their assigned role is `founder` or
`super_user`. Parent links are retained for calendar and
legacy data but no longer confer admin authority. There is
no separate TV parent flag.

### TV state (content type 169)

`CONTENT_TV_STATE = 169` (next free after
`CONTENT_CALL_SIGNAL` = 168), payload message `TvState`
(`content.proto`), carried in the clear in its envelope.

| Field | Number | Type | Meaning |
| --- | --- | --- | --- |
| `item_id` | 1 | bytes (16) or empty | `WatchLibraryItem.item_id` on the TV; empty = TV off. |
| `status` | 2 | string | `"playing"` \| `"paused"` \| `"off"`. |
| `position_seconds` | 3 | uint64 | The position that was true at `stamped_at`. |
| `stamped_at` | 4 | uint64 | Seconds since epoch; when `position_seconds` was true. |
| `remote_member_pubkey` | 5 | bytes (32) | Member holding the remote. |
| `remote_device_pubkey` | 6 | bytes (32) | That member's device holding the remote. |
| `session_id` | 7 | bytes (16) | One continuous viewing; the publisher mints a fresh one when the TV turns on or the item changes. |
| `updated_at` | 8 | uint64 | Seconds since epoch; the version clock. |
| `actor_member_pubkey` | 9 | bytes (32) | Member issuing this version. |
| `actor_device_pubkey` | 10 | bytes (32) | That member's device; the signer. |
| `signature` | 11 | bytes (64) | Ed25519 by the actor device key, over the digest below. |

An on (`playing`/`paused`) state must name a 16-byte
`item_id` and a 16-byte `session_id`; an `off` state must
have an empty `item_id`. The store keeps only the newest
TV state (single row, like locations per member).

Digest (the `signature` field itself is excluded; `lp` is a
u32 LE length prefix plus bytes):

```
SHA256("TWTV\0"
       || item_id (raw bytes, as-is: 0 or 16 bytes)
       || status (lp: u32 LE length + UTF-8 bytes)
       || position_seconds (u64 LE)
       || stamped_at (u64 LE)
       || remote_member_pubkey (32 bytes)
       || remote_device_pubkey (32 bytes)
       || session_id (raw bytes, as-is: 0 or 16 bytes)
       || updated_at (u64 LE)
       || actor_member_pubkey (32 bytes)
       || actor_device_pubkey (32 bytes))
```

in exactly that order. The implementation is
`tv_state_digest` in `rust/src/tv.rs`; the apps must
reproduce it byte for byte.

Control authority, checked at verification against the held
state:

- If the stored state is off (or none), any enrolled member
  may publish a turn-on and becomes the remote holder (the
  published `remote_*` names them). Naming a *different*
  member as remote holder in a turn-on is a remote pass and
  is allowed only from a parent (there is no current
  holder).
- If the TV is on, a new state is accepted ONLY from (a) the
  current remote holder (the actor member+device exactly
  matching the held `remote_member_pubkey` /
  `remote_device_pubkey`), or (b) a household parent (see
  "How parent is determined" above). A parent publish may
  take the remote (`remote_*` = the parent's) or change
  playback. Everyone else is rejected:
  `403 {"error": "TV state rejected: actor not authorized: only the remote holder or a parent may control the TV while it is on"}`.
- A publish whose `remote_*` names a DIFFERENT member than
  the actor is a remote pass — allowed only from the current
  holder or a parent. While the TV is on, the named remote
  holder must be a registered member whose named device is
  enrolled and currently trusted for them (a pass must land
  on a member's actual device).
- Version rule: per the single held row, the greatest
  `updated_at` wins. An older version, or a different
  payload at the same `updated_at`, is rejected as stale
  (the identical payload at the same clock is a re-arrival
  and is accepted), exactly as watch progress.

#### GET /watch/tv

Returns the current TV state. Authenticated: any enrolled
member may read it; unauthenticated requests return 401 and
registered-but-not-enrolled members 403. No parameters.
Success, HTTP 200 — when a state is held, all fields of the
held version:

```json
{
  "capabilities": { "can_take_remote": false },
  "item_id": "<32 hex chars>",
  "status": "playing",
  "position_seconds": 42,
  "stamped_at": 1700000000,
  "remote_member_pubkey": "<64 hex chars>",
  "remote_device_pubkey": "<64 hex chars>",
  "session_id": "<32 hex chars>",
  "updated_at": 1700000000,
  "actor_member_pubkey": "<64 hex chars>",
  "actor_device_pubkey": "<64 hex chars>"
}
```

`can_take_remote` says whether the caller may take the
remote from whoever holds it; it does not say whether the
TV is on or who holds it now.

All ids/pubkeys are lowercase hex; `position_seconds` is
the position that was true at `stamped_at` (clients advance
it locally while `status` is `"playing"`). When no state
has ever been published, the same shape is returned as an
off state: `"item_id": ""`, `"status": "off"`,
`"position_seconds": 0`, `"stamped_at": 0`,
`"remote_member_pubkey": ""`, `"remote_device_pubkey": ""`,
`"session_id": ""`, `"updated_at": 0`,
`"actor_member_pubkey": ""`, `"actor_device_pubkey": ""`.
A store failure returns HTTP 500 `{"error": "Store error"}`.
Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.

### Couch seat (content type 170)

`CONTENT_COUCH_SEAT = 170`, payload message `CouchSeat`
(`content.proto`), in the clear, signed by the member's own
device (a member seats only themselves: the acting device
must be an enrolled, currently trusted device of the actor
member). A member sits down / leaves while the TV is on;
clients heartbeat by re-issuing `seated = true` with a later
`updated_at`.

| Field | Number | Type | Meaning |
| --- | --- | --- | --- |
| `session_id` | 1 | bytes (16) | The `TvState.session_id` this seat belongs to. |
| `seated` | 2 | bool | `true` = sitting down; `false` = left (the leave tombstone). |
| `updated_at` | 3 | uint64 | Seconds since epoch; the version clock / heartbeat time. |
| `actor_member_pubkey` | 4 | bytes (32) | Member taking/leaving the seat. |
| `actor_device_pubkey` | 5 | bytes (32) | That member's device; the signer. |
| `signature` | 6 | bytes (64) | Ed25519 by the actor device key, over the digest below. |

Digest (signature excluded):

```
SHA256("TWSEAT\0"
       || session_id (raw 16 bytes)
       || seated (1 byte: 0 or 1)
       || updated_at (u64 LE)
       || actor_member_pubkey (32 bytes)
       || actor_device_pubkey (32 bytes))
```

The implementation is `couch_seat_digest` in
`rust/src/tv.rs`. Version rule: newest per (member,
session) wins, stale/conflicting versions rejected exactly
as TV state.

#### GET /watch/couch

Returns the currently seated members for the CURRENT TV
session. Authenticated: any enrolled member. No parameters.
The result is the newest seat record per member for the
held TV state's `session_id`, only `seated = true`, and
only seats with `updated_at` within the last 120 seconds of
the node's current time (clients heartbeat; stale seats
vanish). When the TV is off (or no state is held) the result
is empty. Success, HTTP 200 (shape mirrors `GET /locations`):

```json
{"seats": [{"member_pubkey": "<64 hex chars>", "updated_at": 1700000000}], "count": 1}
```

Entries are ordered by member pubkey. A store failure
returns HTTP 500 `{"error": "Store error"}`. Wrong-method
requests return HTTP 405 `{"error": "Method Not Allowed"}`.

### Couch chat (content type 171)

`CONTENT_COUCH_CHAT = 171`, payload message `CouchChat`
(`content.proto`), in the clear, signed by the sending
member's device. A short live chat line during a viewing;
any enrolled member may post lines and read them (it is the
family's living room).

| Field | Number | Type | Meaning |
| --- | --- | --- | --- |
| `session_id` | 1 | bytes (16) | The `TvState.session_id` the line belongs to. |
| `message_id` | 2 | bytes (16) | Random per line. |
| `kind` | 3 | string | `"text"` \| `"remote_request"`. |
| `text` | 4 | string | The line; at most 500 characters — longer is rejected. |
| `created_at` | 5 | uint64 | Seconds since epoch. |
| `actor_member_pubkey` | 6 | bytes (32) | Member sending the line. |
| `actor_device_pubkey` | 7 | bytes (32) | That member's device; the signer. |
| `signature` | 8 | bytes (64) | Ed25519 by the actor device key, over the digest below. |

Digest (signature excluded; `lp` is a u32 LE length prefix
plus bytes):

```
SHA256("TWCHAT\0"
       || session_id (raw 16 bytes)
       || message_id (raw 16 bytes)
       || kind (lp)
       || text (lp)
       || created_at (u64 LE)
       || actor_member_pubkey (32 bytes)
       || actor_device_pubkey (32 bytes))
```

The implementation is `couch_chat_digest` in
`rust/src/tv.rs`. There is no version rule: every line is a
distinct note. The 500-character cap counts characters, not
bytes. Lines for old sessions are kept (storage is tiny).

#### GET /watch/chat?session=<hex>&since=<unix>

Returns lines for that session with `created_at > since`,
ordered by `created_at` then `message_id`. Authenticated:
any enrolled member. `session` (32 hex chars, 16 bytes) is
required — a missing or invalid value returns HTTP 400
`{"error": "Missing or invalid session"}`. `since` (unix
seconds) defaults to 0; a non-numeric value returns HTTP
400 `{"error": "Invalid since"}`. Success, HTTP 200:

```json
{"lines": [{"message_id": "<32 hex chars>", "member_pubkey": "<64 hex chars>", "kind": "text", "text": "hello", "created_at": 1700000000}], "count": 1}
```

A store failure returns HTTP 500 `{"error": "Store error"}`.
Wrong-method requests return HTTP 405
`{"error": "Method Not Allowed"}`.
