# Lictor protocol (version 1)

This directory is the contract between the Lictor server and client libraries.
The supported version is in [`VERSION`](VERSION) (a plain integer) and is returned by
`GET /v1/health` as `protocol`. That endpoint answers `200` while the server's database works and
`503` (with `ok: false` and the same `protocol`) when it does not. The server release tag (`vX.Y.Z`) and the protocol
version are independent: `VERSION` grows only on incompatible protocol changes.

Files: [`openapi.yaml`](openapi.yaml) (JSON API), [`test-vectors.json`](test-vectors.json)
(token, activation-code and reclaim-proof vectors every client must pass).

## Principles

- The app never asks for an e-mail address and has no account, sign-in or license key. The e-mail
  address is typed only on a web page of the server, like in any web shop.
- The license token is bound to the device key (`dev`). The server does not check that the app holds the
  private key when it registers a device (claim, activate_code, import); possession of the key is proven
  only by `reclaim`, which requires a signature.
- The app talks to the server over the JSON API below. The web pages are opened in the browser and
  are **not** part of the API contract (see "Web pages").

## Device key

Every request that registers a device carries `device_pubkey`, base64url without padding, in exactly
one of two formats; anything else is rejected with `400 invalid_request`:

- **ECDSA P-256**: the 65-byte uncompressed point (`0x04 || X || Y`, SEC 1). Android's
  `PublicKey.getEncoded()` returns an X.509 SubjectPublicKeyInfo; the client must convert it to the raw
  uncompressed point. The server checks that the point is on the curve.
- **Ed25519**: the raw 32-byte public key.

Create a non-exportable key in the Android Keystore: EC P-256 from API 23, Ed25519 from API 33.
Android before API 33 has no system Ed25519 verification, so a library needs its own implementation
to verify tokens (the token itself is always signed with Ed25519 by the server).

## Lifecycle

### Buy or restore (device flow)

1. **Start.** The app creates a random `verifier` (32 bytes) and stores it locally. It sends
   `challenge = SHA-256(verifier)` to `POST /v1/flow/start` with its `app_id`, `kind` (`buy` or
   `restore`) and a `device_label` (text shown on the confirmation page; sanitized by the server,
   not an identifier). The response has the `flow_id` and the `url` of the web page.
   If there is no network, fail immediately and do not open the browser.
2. **Web step.** The app opens `url` in the browser. The user types the e-mail address there:
   - *buy*: confirms the address, pays at YooKassa and returns to a "payment done" page.
   - *restore*: receives an e-mail with a link, opens it and presses "Yes, it is me".
3. **Claim.** The app polls `POST /v1/flow/claim` with `verifier` and `device_pubkey`: in `onResume`,
   and about every 2 seconds while the app is open for up to 2 minutes, later at the next start.
   Answers: `pending` (keep polling), `ok` with the token, `failed` (denied or payment failed),
   `expired` (unknown, expired or used by another device; the answers are deliberately identical).
   A repeated claim with the same verifier and key is accepted for 5 minutes after the first one
   (a lost response), without changing the devices. If claim fails with `eviction_limit` or
   `license_revoked`, nothing is consumed: the flow stays confirmed.
4. **Fallback code.** The "paid" page, the restore confirmation page and the purchase e-mail show an
   activation code `XXXX-XXXX`. If the claim did not complete, the user types it into the app and the
   app calls `POST /v1/activate_code`. The code is single-use and valid for 24 hours.
5. **Deep link.** The page's "Open the app" button is an Android App Link to
   `https://<host>/open/<app_id>`, where `<app_id>` is the app id of the flow (lower case); every app
   declares its own exact path. The plain `https://<host>/open` stays as a fallback page for older
   manifests. The link carries no secret; it only brings the user back to the app.

Flow states: `created`, `email_sent`, `confirmed`, `claimed`, `failed`, `denied`; a flow lives 24 hours.
After a confirmed purchase or restore the code lives 24 hours from confirmation.

### Use and refresh

The app verifies the token locally on every launch (see "Token format"). It renews the token silently
with `POST /v1/refresh` when it has network and about 10 days remain before `exp` (from about day 20 of
30), and always when the token has already expired. A client may keep working for a grace period
(for example 14 days) after `exp` when the network is down; that is a client policy.

**Do not lock the user out on a timeout or a 5xx response.** Block only on explicit
`license_revoked` or `device_revoked` answers. When `device_revoked` carries `"reclaimable": true`,
offer "Restore on this phone".

### Offer (price for the buy button)

`GET /v1/offer?app_id=<id>` returns the price of the app's product as JSON with exactly four string
fields: `product_id`, `price` (decimal string such as `100.00`), `currency` (ISO 4217, upper case) and
`description`. The request needs no token or device key. A successful response carries
`Cache-Control: public, max-age=300`; errors are `no-store`. An unknown, empty or missing `app_id` gives
`400 unknown_app`.

The offer is informative only. The amount actually charged is always set by the server when the payment
is created, so a stale or missing price can never change what the user pays. A client should treat any
unexpected answer (including a 404 from an older server) as "no price" and keep the buy button working.

### Reclaim an evicted device

An evicted device may return within 30 days without an e-mail: `POST /v1/reclaim` with its old token,
`device_pubkey`, a timestamp `ts` and a signature `proof` made with the device key.

- `proof` signs the ASCII message `"lictor.reclaim.v1." + token + "." + ts` where `token` is exactly the
  request string and `ts` is the decimal unix time in seconds (no sign, no leading zeros).
- ECDSA P-256 keys: SHA-256 over the message, signature in ASN.1 DER. Ed25519 keys: the raw 64-byte
  signature over the message. `proof` is base64url without padding.
- The server accepts `|now - ts| <= 5 minutes`; on `invalid_proof` it returns `server_time` so a client
  with a wrong clock can retry.
- Reclaiming evicts another device (the oldest by last use) and counts toward the limit of
  5 evictions per 30 days. A device removed by an administrator is never reclaimable.

### Import of a RuStore purchase

A user who bought in RuStore can import the purchase without an e-mail address:
`POST /v1/import/rustore` with `purchase_ref` (the numeric `invoiceId`), `purchase_id` (the UUID
`purchaseId`) and `device_pubkey`. Both identifiers come from the RuStore payments SDK
(`Purchase.invoiceId`, `Purchase.purchaseId`). The `invoiceId` is not a secret (a number); the
`purchaseId` is the secret that proves ownership.

- First import: the server checks the invoice through the RuStore API (status `CONFIRMED`) and that
  `purchase_id` equals the `purchaseId` returned by the API. It stores only `SHA-256(purchase_id)`.
- Repeat import (another device, or after reinstalling): answered **without** calling RuStore, by
  comparing the hash of `purchase_id`. A wrong `purchase_id` gives `403 purchase_not_verified`.
- The response is the same as for `activate_code`: a token at once. The device limit, eviction and the
  eviction limit apply as usual.

## Token format

```
token = b64u(payload) + "." + b64u(signature)
```

`b64u` is base64url (RFC 4648 section 5) without padding. The signature is Ed25519 over the ASCII
bytes `"lictor.v1." + <payload segment exactly as received>`.

Payload (field order and absence of whitespace are fixed by the server):

```json
{"v":1,"lid":"<license uuid>","product":"premium","dev":"<b64u device public key>","iat":1700000000,"exp":1702592000}
```

`exp = iat + token lifetime` (30 days by default).

### Offline verification

Verify in this order; stop at the first failure:

1. Structure: exactly two segments separated by `.`, both strict base64url without padding,
   signature 64 bytes.
2. Signature: Ed25519 over `"lictor.v1." + payload segment` using the server public key.
   **Verify the received bytes. Never re-serialize the JSON.**
3. `v` equals the protocol version you support.
4. `product` equals the product you expect.
5. `dev` equals the base64url of this device's public key.
6. `exp` is later than the current time.

The server public key comes from `GET /v1/pubkey` (`public_key` is standard base64 of the 32-byte
key) and should be embedded in the app. `kid = hex(sha256(public_key)[:8])` identifies the key; it is
returned next to tokens and by `/v1/pubkey`, never inside the payload. There is no key rotation in
version 1: the server accepts exactly one signing key.

**Changing the server signing key invalidates every issued token.** The public key is built into the
client apps, so a key change needs a new client release with the new public key; after the server switches
to the new key, users restore their purchase ("Restore purchase") to get a new token. Keep the private key
separate from database backups: losing it forces such a change.

## Activation code

8 characters of Crockford base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 40 random bits),
displayed as `XXXX-XXXX`. Input normalization (a client may apply it before sending; the server always
does): trim, remove spaces and dashes, upper-case, `O` to `0`, `I` and `L` to `1`. The result must be
exactly 8 alphabet characters; `U` is not valid. The server answers `401 invalid_code` for every
failure (unknown, expired, used, malformed), without telling which.

## Test vectors

`test-vectors.json` contains:

- `seed_base64`, `public_key_base64`, `kid`, `valid` tokens (with the input payload) and `invalid`
  tokens with the expected error: `malformed`, `bad_signature`, `unsupported_version`,
  `product_mismatch`, `device_mismatch`, `expired`. Each case has `now` (unix seconds). Signing is
  deterministic.
- `activation_codes`: `{input, normalized}` pairs; `normalized` is `null` for invalid input.
- `reclaim_proofs`: for ECDSA P-256 and Ed25519, `device_pubkey`, `token`, `ts`, `now`, the signed
  `message` (`lictor.reclaim.v1.<token>.<ts>`), `proof` and `valid`. A proof is valid when the signature verifies and `|now - ts| <= 300`. ECDSA signatures are
  not deterministic, so the vectors contain fixed signatures.

A client library copies this file and checks `protocol_version` against the version it implements.

## Web pages (not part of the API contract)

The server serves small HTML pages (Russian text, no scripts, no external resources): `/f/<flow_id>`
(e-mail and payment), `/c/<token>` (restore confirmation; the link opened from the e-mail changes
nothing, only the button does), `/paid/<flow_id>/<secret>` (payment result), `/open/<app_id>` (App Link target; `/open` is a fallback)
and `/.well-known/assetlinks.json`. Their layout and texts may change without a protocol version bump.
Clients must only know how to open `url` from `flow/start`.

## Client rules

- Keep the `verifier` only on the device; it leaves the app only in `flow/claim`.
- Poll about every 2 seconds for up to 2 minutes, in `onResume`, and again at the next start.
- Do not open the browser when there is no network.
- Never block the user on a timeout or 5xx; block only on explicit `license_revoked` / `device_revoked`.
- Exclude the token and the verifier from Android Auto Backup and never write them to logs.

## Limitations

- A token is valid offline until `exp`. A device that was evicted or revoked keeps working until its
  token expires and cannot obtain a new token. Revoking a license takes effect at the next refresh or
  at `exp` (up to 30 days offline).
- `reclaim` requires a valid token for the device, a fresh signature by the device key and a revocation
  not older than 30 days. A signature repeated inside the 5-minute window is not separately protected.
- At claim time the server cannot prove that the app is genuine; anyone who holds the `verifier` can
  claim. Keep it private.
- Anyone who learns both RuStore identifiers (`invoiceId` and `purchaseId`) of a purchase can occupy a
  device slot of that license. It is limited by the device limit, eviction and the limit of 5
  evictions per 30 days; an administrator can revoke the license. Licenses imported from RuStore have no
  e-mail. A repeat import works only while the app can obtain the purchase ids from the store SDK;
  otherwise restoration is done by an administrator.
- One server process; rate limits live in memory and reset on restart. Limits are weak by design
  (IPv6 addresses share a /64 budget, carrier-grade NAT shares one address).

## Errors

All JSON errors: `{"error":{"code":"snake_case","message":"English text"}}`.

| code | HTTP | meaning |
|---|---|---|
| `invalid_request` | 400 | malformed JSON, bad field format or key format, body over 16 KiB |
| `unknown_app` | 400 | `app_id` is not configured |
| `invalid_code` | 401 | `activate_code`: unknown, expired, used or malformed code |
| `invalid_token` | 401 | bad signature, or `device_pubkey` differs from the token's `dev` |
| `invalid_proof` | 401 | reclaim signature or timestamp is wrong (`server_time` is included) |
| `device_revoked` | 403 | the device was evicted or revoked; `reclaimable` says whether `reclaim` may work |
| `license_revoked` | 403 | the license was revoked |
| `purchase_not_verified` | 403 | the store does not confirm the purchase or `purchase_id` is wrong |
| `eviction_limit` | 429 | more than 5 device replacements in 30 days |
| `rate_limited` | 429 | too many requests |
| `provider_disabled` | 404 | the store import is not configured |
| `provider_error` | 502 | upstream provider failed |
| `not_found` | 404 | unknown endpoint |
| `internal_error` | 500 | storage or signing failure |

## Rate limits

Per hour, sliding window; the operator can scale them with `LICTOR_RATE_MULT`. IPv6 addresses are
counted per /64.

| endpoint | limit |
|---|---|
| `/v1/flow/start` | 20 per IP |
| `/v1/flow/claim` | 150 per challenge, 3000 per IP |
| `/v1/activate_code` | 20 per IP; failed attempts are also counted globally (2000 per hour block all clients) |
| `/v1/reclaim` | 20 per IP |
| `/v1/import/rustore` | 10 per IP; failed attempts count toward the same global failure limit |
| `/v1/refresh` | 60 per IP |
| `/v1/offer` | 120 per IP |
| web forms | 20 POSTs per IP; restore e-mails: 1 per 60 s and 3 per hour per address |

## Versioning

`VERSION` is bumped only for incompatible changes. Clients should read `protocol` from `/v1/health`
and refuse to talk to a server with a higher version than they implement.

Additive changes (new endpoints, new response fields) do not change `VERSION`; clients ignore unknown
fields. `/v1/offer` was added this way and introduces no new error codes. A 404 on `/v1/offer` means
"server without offers".
