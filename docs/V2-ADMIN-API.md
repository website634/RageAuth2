# RageAuth V2 Signed Admin API

The V2 Admin API provides application-scoped license, presence, reseller, and
read-only file operations for trusted server-side integrations. It is not a
browser API and must never be called with secrets embedded in JavaScript or a
loader executable.

## Endpoint And Credentials

Production base URL:

```text
https://api.ragebyte.xyz/v2-control-api/admin
```

Each request requires three independent application credentials:

```text
Admin API key              Bearer authentication and application selection
Request signing key        HMAC-SHA256 request integrity and replay protection
Response signing key       HMAC-SHA256 response authentication
```

The two signing keys are base64-encoded 32-byte values. Store all three in a
server-side secret manager. Rotate them through the RageAuth admin portal after
suspected disclosure. Never send the core API secret, gateway admin key, file
encryption key, database credentials, or a loader session token to an external
developer.

## Signed Request

Required headers:

```text
Authorization: Bearer <admin-api-key>
Accept: application/json
Content-Type: application/json             # requests with a JSON body
X-Timestamp: <current Unix seconds>
X-Nonce: <new base64url random value>
X-Signature: v1,hmac-sha256,<base64url HMAC>
X-Request-ID: <optional 1-80 character correlation ID>
```

Timestamps must be within the server's 30-second signing window. Every nonce is
single-use per application. A repeated nonce returns `401` even when the rest of
the request is identical.

The exact canonical request is UTF-8 text joined with line feeds:

```text
UPPERCASE_METHOD
PERCENT_ENCODED_PATH
SORTED_PERCENT_ENCODED_QUERY
SORTED_CONTROLLED_HEADERS
LOWERCASE_SHA256_OF_EXACT_BODY_BYTES
UNIX_TIMESTAMP
NONCE
```

The path keeps `/` unescaped. Query pairs are sorted by key and value; repeated
keys are retained. Header names are lowercase and sorted. For this API, sign the
headers actually sent from this controlled set: `accept`, `authorization`,
`content-type`, `host`, and `x-request-id`. Empty sections remain as empty lines.

Generate the signature with the base64-decoded request-signing key:

```text
v1,hmac-sha256,BASE64URL_NO_PADDING(
  HMAC-SHA256(request_signing_key, canonical_request)
)
```

TLS certificate and hostname validation remain mandatory. Request signing does
not replace HTTPS.

## Verify Every Response

For a successful signed request, read `X-Timestamp` and `X-Signature`. Build:

```text
HTTP_STATUS
LOWERCASE_SHA256_OF_EXACT_RESPONSE_BODY_BYTES
ORIGINAL_REQUEST_SIGNATURE
ORIGINAL_REQUEST_TIMESTAMP
ORIGINAL_REQUEST_NONCE
RESPONSE_TIMESTAMP
```

Verify `X-Signature` with the base64-decoded response-signing key using constant
time comparison. Reject the response if the signature, timestamp window, body
hash, or original request binding differs. Authentication/signature failures
cannot be response-signed because no valid request transcript exists; they carry
`X-Response-Signing: unavailable-no-valid-request-signature` and must remain
failures. Streaming downloads carry `X-Response-Signing: skipped-streaming` and
must be validated using HTTPS plus the file metadata/hash policy.

## Python Signing Example

```python
import base64, hashlib, hmac, json, secrets, time
from urllib.parse import quote, urlencode, urlsplit
import requests

def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")

def signed_request(method, url, admin_key, request_key_b64,
                   response_key_b64, payload=None):
    body = b"" if payload is None else json.dumps(
        payload, separators=(",", ":")
    ).encode()
    timestamp = str(int(time.time()))
    nonce = b64url(secrets.token_bytes(24))
    request_id = b64url(secrets.token_bytes(12))
    parsed = urlsplit(url)
    query_pairs = []
    if parsed.query:
        from urllib.parse import parse_qsl
        query_pairs = sorted(parse_qsl(parsed.query, keep_blank_values=True))
    query = urlencode(query_pairs, doseq=True, quote_via=quote, safe="")
    headers_to_sign = {
        "accept": "application/json",
        "authorization": f"Bearer {admin_key}",
        "host": parsed.netloc,
        "x-request-id": request_id,
    }
    if payload is not None:
        headers_to_sign["content-type"] = "application/json"
    canonical_headers = "\n".join(
        f"{key}:{value}" for key, value in sorted(headers_to_sign.items())
    )
    canonical = "\n".join([
        method.upper(), quote(parsed.path, safe="/"), query,
        canonical_headers, hashlib.sha256(body).hexdigest(),
        timestamp, nonce,
    ])
    request_key = base64.b64decode(request_key_b64, validate=True)
    request_signature = "v1,hmac-sha256," + b64url(
        hmac.new(request_key, canonical.encode(), hashlib.sha256).digest()
    )
    headers = {**headers_to_sign,
        "x-timestamp": timestamp, "x-nonce": nonce,
        "x-signature": request_signature}
    response = requests.request(method, url, data=body, headers=headers,
                                timeout=(5, 30), allow_redirects=False)

    response_timestamp = response.headers.get("x-timestamp", "")
    response_canonical = "\n".join([
        str(response.status_code), hashlib.sha256(response.content).hexdigest(),
        request_signature, timestamp, nonce, response_timestamp,
    ])
    response_key = base64.b64decode(response_key_b64, validate=True)
    expected = "v1,hmac-sha256," + b64url(
        hmac.new(response_key, response_canonical.encode(),
                 hashlib.sha256).digest()
    )
    if not hmac.compare_digest(response.headers.get("x-signature", ""),
                               expected):
        raise RuntimeError("RageAuth response signature is invalid")
    return response
```

## License Operations

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/licenses/generate` | Generate 1-1000 unique keys; optional `reseller_id` persists native reseller-instance ownership |
| `POST` | `/licenses/assign-reseller` | Atomically backfill exact existing codes to an active reseller instance without cross-reseller reassignment |
| `GET` | `/licenses?limit=100&offset=0&status=all&search=&reseller_id=` | Paginated live key status and device/IP/presence data, optionally filtered by reseller |
| `GET` | `/licenses/by-code/{code}` | Exact key lookup |
| `GET` | `/licenses/{license_id}` | Lookup by UUID |
| `DELETE` | `/licenses/{license_id}` | Soft-delete a key |
| `POST` | `/licenses/{license_id}/freeze` | Pause an activated key without consuming remaining time |
| `POST` | `/licenses/{license_id}/unfreeze` | Resume a frozen key |
| `POST` | `/licenses/{license_id}/add-time` | Add minutes to a key |
| `POST` | `/licenses/{license_id}/ban` | Ban a key with an optional reason |
| `POST` | `/licenses/{license_id}/unban` | Remove the ban |
| `POST` | `/licenses/{license_id}/reset-hwid` | Reset only machine HWID/device binding |
| `POST` | `/licenses/{license_id}/reset-gpu-hwid` | Reset only GPU ID binding |
| `POST` | `/licenses/cod/{license_id}/hard-reset` | COD only: revoke the complete activation and return the same code to unused state |
| `POST` | `/licenses/arc/{license_id}/hard-reset` | Arc only: revoke the complete activation and return the same code to unused state |
| `GET` | `/licenses/gate` | Read application-wide freeze state |
| `POST` | `/licenses/gate/freeze` | Freeze all used and unused keys for the application |
| `POST` | `/licenses/gate/unfreeze` | Resume the application license gate |
| `POST` | `/licenses/gate/add-time` | Idempotently add time to keys active when the gate froze |

Generate example:

```json
{
  "count": 25,
  "duration_minutes": 43200,
  "lifetime": false,
  "is_credentials_license": true,
  "code_prefix": "rage-",
  "code_pattern": "xxxxxx-xxxxxx-xxxxxx",
  "code_character_set": "lower_alnum",
  "note": "July reseller allocation"
}
```

Use either `duration_minutes`, `lifetime: true`, or `license_type_id`. Pattern
characters `x`/`X` are random placeholders; other letters, digits, `_`, and `-`
are literals. Supported character sets are `upper_alnum`, `lower_alnum`,
`mixed_alnum`, `letters`, `lower_letters`, `mixed_letters`, `numbers`, and
`hex`. Generation is serialized per application and treats case-folded values
as duplicates, so concurrent admin and reseller requests cannot create keys
that become ambiguous during case-insensitive login.

Each `LicenseInfo` includes creation/update/activation/expiry timestamps,
remaining seconds, status, used/active/expired/lifetime/frozen/banned flags,
ban reason, reseller, user, HWID, GPU ID, known IPs, last seen, online/offline
presence, active session count, and presence timeout.

### COD And Arc Hard Reset

Hard reset is a destructive, application-scoped operation available only on the
isolated COD and Arc V2 Admin APIs. Send the application-specific Admin API key
and signing keys exactly as for every other Admin API request:

```http
POST /v2-control-api/admin/licenses/cod/9d58b0e6-3cab-4f45-b649-f781bdc741d0/hard-reset
Content-Type: application/json

{"confirmation":"HARD_RESET","reason":"Approved ownership reset"}
```

For Arc, replace the `cod` path segment with `arc`. Sign the complete public
pathname, including that application segment, with the matching application's
request-signing key.

The operation revokes core and gateway sessions, removes the gateway device-key
binding and retained hardware inventory, clears machine/GPU/IP/user-variable
data, revokes the active license-to-user relationship, and anonymizes the old
license-authenticated user. The same license code then reports `unused` and can
be activated again by a new device as a new user.

The code, original configured duration, lifetime setting, license type, note,
reseller ownership, and ban state are preserved. Time added to the old active
membership is not transferred because a hard reset creates a brand-new
activation lifecycle. Use `unban` separately when a banned key should also be
made usable. An application-wide freeze still applies after the reset.

The request fails closed if gateway session/device cleanup cannot be confirmed.
It is idempotent for an already-unused key and records
`admin_api.license.hard_reset` in the audit log. This route is intentionally not
available to reseller tokens.

## User, Presence, Reseller, And File Operations

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/active-users` | Current application sessions/presence |
| `GET` | `/user/{username_or_license_code}` | User/key membership details |
| `POST` | `/adjust-membership-time` | Add/remove membership minutes |
| `POST` | `/reset-devices` | Legacy credential-based device reset |
| `GET/POST` | `/reseller-spaces` | List/create application-scoped reseller spaces |
| `GET/POST/DELETE` | `/reseller-spaces/{reseller_id}/integration` | Inspect, provision, or revoke a dedicated reseller API endpoint |
| `POST` | `/reseller-spaces/{reseller_id}/integration/rotate-key` | Rotate its Ed25519 keys; keep the endpoint UUID unless explicitly requested |
| `GET/DELETE` | `/reseller-spaces/{id}` | Inspect/disable a reseller space |
| `POST` | `/reseller-spaces/{id}/rotate-token` | Issue a replacement scoped token |
| `POST` | `/reseller-spaces/{id}/revoke-token` | Revoke reseller access |
| `GET` | `/files` and `/files/{id}` | Read file metadata |
| `GET` | `/files/{id}/download` | Authenticated download |
| `DELETE` | `/files/{id}` | Delete a file record/object |

There is deliberately no developer file/loader upload endpoint in V2. Admin
portal uploads, if enabled for an operator workflow, are not exposed through
this API. Reseller tokens are returned only when created or rotated; store them
as secrets and grant the minimum scopes.

The live machine-readable contract is available at:

```text
https://api.ragebyte.xyz/v2-control-api/admin/openapi.json
```

Do not automatically retry a mutating request after an ambiguous timeout.
`/licenses/gate/add-time` is explicitly idempotent through `operation_id`; for
other writes, fetch current state before deciding whether to submit again.
