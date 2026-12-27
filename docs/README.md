# Lictor server: operations guide

Lictor is a small license server for Android apps: YooKassa payments on a web page, Ed25519 tokens that
apps verify offline, device binding, restore by e-mail link, RuStore import and a CLI for support.
One process, one SQLite file, configuration only through environment variables. The e-mail address is
typed only on the server's web pages, never in the app (see "How users get a license" below).
The wire protocol is documented in [`../protocol/`](../protocol/README.md).

## How users get a license

1. The app starts a *flow* (`POST /v1/flow/start`) and opens the returned page in the browser.
2. **Buy:** the user enters the e-mail address on the page, confirms it, pays at YooKassa and lands on a
   "payment done" page. **Restore:** the user enters the e-mail address, receives a link, opens it and
   presses "Yes, it is me" (opening the link alone changes nothing, so mail scanners are harmless).
3. The app polls `POST /v1/flow/claim` and receives the token. If that fails, the page and the e-mail
   show an activation code which the user types into the app (`POST /v1/activate_code`).
4. An evicted device can come back without an e-mail (`POST /v1/reclaim`, signed by the device key).

The pages are Russian, contain no scripts and load nothing from other hosts. Their texts are in
`web/templates/*.html` and the e-mail texts in `internal/mail/templates/*.txt`.

## Quick deploy (Docker)

Requirements: a Linux host with `curl`, Docker and the Docker Compose plugin, a dedicated sub-domain
(for example `license.example.com`, see "Domain and App Links") and a reverse proxy with TLS in front
(see "Reverse proxy").

```sh
curl -fsSL https://github.com/darmoise/lictor-server/releases/latest/download/bootstrap.sh | sh -s -- --dir /opt/lictor
```

**Warning.** Running a script fetched over the network without reading it is unsafe. This script asks
for secrets and starts a container. Prefer to download, read and then run it:

```sh
curl -fsSLO https://github.com/darmoise/lictor-server/releases/latest/download/bootstrap.sh
curl -fsSLO https://github.com/darmoise/lictor-server/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS   # optional, see the trust note below
less bootstrap.sh
sh bootstrap.sh --dir /opt/lictor
```

What the script does:

1. Checks `docker` and `docker compose`, finds the latest release tag (or uses `--version`), and
   downloads `compose.yaml` and `SHA256SUMS` from that release; it verifies the `compose.yaml` checksum.
2. If `.env` does not exist, it creates it (mode 600) either from `--env-file <path|https-URL>` or by
   asking questions on the terminal (also works under `curl | sh`, because it reads `/dev/tty`): the
   public URL, YooKassa shop id and secret, products, four facts about one app (id, name, package,
   signing-certificate SHA-256) which it turns into `LICTOR_APPS`, and the SMTP settings.
   `LICTOR_SIGNING_KEY` and `LICTOR_CODE_HMAC_KEY` are generated if missing. Required keys:
   `LICTOR_PUBLIC_URL`, `YOOKASSA_SHOP_ID`, `YOOKASSA_SECRET_KEY`, `LICTOR_PRODUCTS`, `LICTOR_APPS`,
   `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`.
3. If `.env` exists, only the `LICTOR_VERSION` line changes. Keys are never regenerated.
4. Runs `docker compose pull` and `docker compose up -d`, waits until the container is healthy (through
   `docker inspect`, so it also works without a published port), then prints the public key, the YooKassa
   webhook URL and useful commands. If the published port is not reachable (a proxy network replaces
   it), it prints a hint instead of failing: use `docker compose exec lictor /lictor healthcheck` and
   `curl https://license.example.com/v1/pubkey`.

Options: `--dir <path>` (default `./lictor`), `--version <tag>`, `--env-file <path|https-URL>`,
`--yes` (no confirmation prompts; required when there is no terminal), `-h`. There are no other flags.

**Trust note.** `SHA256SUMS` comes from the same release as the files it covers. It protects against
corruption and mixing versions, but not against a tampered release: the root of trust is TLS and the
GitHub account that publishes the release. The real protection for `bootstrap.sh` is reading it.
The image is pulled from `ghcr.io` by tag; its integrity is provided by the registry. Artifact
signing is out of scope for now. An `--env-file` URL may carry secrets, so only https is accepted.

When the first release is published, the package `ghcr.io/darmoise/lictor-server` is private by
default; make it public in the GitHub package settings or `docker compose pull` will fail anonymously.

Editing `.env` by hand: put values in single quotes (`KEY='value'`); a value must not contain a single
quote or a line break. Without quotes Docker Compose interpolates `$`. Put your own Compose changes
in `compose.override.yaml`; the script never touches it.

### Manual alternatives

Compose without the script: download `compose.yaml` and `.env.example` from a release, copy
`.env.example` to `.env`, fill it in, add `LICTOR_VERSION='vX.Y.Z'` and run `docker compose up -d`.

Plain `docker run`:

```sh
docker volume create lictor-data
docker run -d --name lictor --restart unless-stopped --env-file .env \
  -e LICTOR_TRUSTED_PROXY=true -p 127.0.0.1:8080:8080 -v lictor-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/darmoise/lictor-server:vX.Y.Z
```

`docker run --env-file` keeps single quotes literally, so with plain `docker run` write the values in
`.env` without quotes (Compose strips them). The image runs as uid 65532. A named volume works out of the box (ownership is copied from the
image). With a bind mount, create the directory first: `chown 65532:65532 /srv/lictor-data`.

## Prices

`LICTOR_PRODUCTS` is the source of truth for prices. A payment is accepted only when its amount and currency
equal the product price at the moment the webhook (or the return page) is processed. If you change a price while
payments created at the old price are still being paid, the server refuses them: it creates no license and logs an
error ("paid payment does not match the configured price") with the payment id, the amount paid and the expected
amount. Handle such payments by hand (`lictor issue` or a refund in YooKassa).

The price is also published to apps through `GET /v1/offer?app_id=<id>` (price, currency, description), so
the app can show it on the buy button. After you change `LICTOR_PRODUCTS` and restart the server, clients see
the new price within about 5 minutes (HTTP cache) plus the client's own cache of up to 10 minutes. The
`description` is used both in the offer and in the YooKassa payment. A price change affects new payments only.
The currency must be a 3-letter code (`A-Z` after upper-casing); the server refuses to start otherwise.

## Update and rollback

Update: run `bootstrap.sh` again (`--dir` the same). It pulls the newest release and restarts the
service; `.env` and the data volume are kept. Pin a release with `--version vX.Y.Z`.

Rollback: run `bootstrap.sh --version <old tag>`. The database schema only moves forward, so take a
backup before every update and restore it after a rollback (see below).

## Backup and restore

Backup (consistent copy through `VACUUM INTO`, streamed to stdout; no file is left on the volume):

```sh
docker compose exec -T lictor /lictor backup --out - > backup-$(date +%F).db && echo ok
```

The `-T` flag is required (no pseudo-terminal) and the exit code must be checked.
`backup --out PATH` writes to a file instead and refuses to overwrite an existing one.

Restore (the service must be stopped; it replaces the database atomically after an integrity check
and removes the old `-wal` and `-shm` files):

```sh
docker compose stop lictor
docker compose run --rm -T lictor restore --in - < backup-2026-01-01.db
docker compose start lictor
```

Losing the data volume without a backup loses every license.

## Configuration

The server reads only environment variables and ignores unknown ones. `serve` refuses to start when a
required value is missing or still `CHANGE_ME`, and names the keys (never the values).

| Variable | Required | Default | Description |
|---|---|---|---|
| `LICTOR_SIGNING_KEY` | yes | | Standard base64 of a 32-byte Ed25519 seed (`lictor keygen`). |
| `LICTOR_CODE_HMAC_KEY` | yes | | Server HMAC key (16+ characters); signs the payment return secret. |
| `LICTOR_PUBLIC_URL` | yes | | Base `https://` URL of this server without a path, for example `https://license.example.com`. Used for links in e-mails, the payment return URL and the CSRF check of web forms: `Sec-Fetch-Site` must be `same-origin` or `none` when sent (`cross-site` and `same-site` are rejected), and `Origin` must be absent, `null` or equal to this URL. |
| `LICTOR_APPS` | yes | | JSON array of apps, see "Apps". |
| `LICTOR_TZ` | no | `UTC` | IANA time zone for times shown on web pages. |
| `LICTOR_PRODUCTS` | yes | | `id:price:currency:description;...`, for example `premium:100.00:RUB:Premium license`. Product ids use `A-Z a-z 0-9 _ . -`. |
| `YOOKASSA_SHOP_ID` | yes | | YooKassa shop id. |
| `YOOKASSA_SECRET_KEY` | yes | | YooKassa secret key. |
| `YOOKASSA_RECEIPT_MODE` | no | `none` | `basic` adds a receipt to each payment. |
| `YOOKASSA_VAT_CODE` | with `basic` | | VAT code 1..6. |
| `YOOKASSA_API_BASE` | no | `https://api.yookassa.ru` | Override for tests. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM` | yes | | Mail server and sender address. |
| `SMTP_USER`, `SMTP_PASS` | no | | Credentials (need `starttls` or `tls`). |
| `SMTP_TLS` | no | `starttls` | `starttls`, `tls` or `none`. |
| `LICTOR_LEGAL_LINKS` | no | empty | Footer links of the web pages: `Name\|https://url;Name2\|https://url2`, see "Legal footer and contact". |
| `LICTOR_SELLER_INFO` | no | empty | One line about the seller, shown in the footer and in e-mails (up to 200 characters). |
| `LICTOR_SUPPORT_EMAIL` | no | empty | Support address, shown in the footer and in e-mails. |
| `LICTOR_RECONCILE_INTERVAL` | no | `60s` | How often waiting payments are re-checked at the payment provider; `0` turns it off; otherwise `10s` to `1h`. See "YooKassa webhook". |
| `LICTOR_LOG_FORMAT` | no | `text` | `text` (key=value lines) or `json` (one JSON object per line). |
| `LICTOR_TOKEN_TTL` | no | `720h` | Token lifetime (Go duration, at least `1h`). |
| `LICTOR_RATE_MULT` | no | `1` | Multiplier for the built-in rate limits. |
| `LICTOR_TRUSTED_PROXY` | no | `false` | Use the rightmost `X-Forwarded-For` address as client IP. Compose sets `true`. |
| `LICTOR_ADDR` | no | `127.0.0.1:8080` | Listen address. The image sets `0.0.0.0:8080`. |
| `LICTOR_DB` | no | `./lictor.db` | SQLite file. The image sets `/data/lictor.db`. |
| `RUSTORE_KEY_ID`, `RUSTORE_PRIVATE_KEY`, `RUSTORE_PRODUCT_MAP` | all or none | | Enable the RuStore import (see below). |
| `RUSTORE_APP_ID` | no | | Only accept invoices of this numeric RuStore app id. |
| `RUSTORE_API_BASE` | no | `https://public-api.rustore.ru` | RuStore API base URL (see the TLS note in "RuStore import"). |

Read by Compose and `bootstrap.sh` only, not by the server: `LICTOR_VERSION`, `LICTOR_PORT`
(host port, default 8080), `LICTOR_IMAGE`.

Each CLI command validates only what it needs: `keygen` and `healthcheck` work with an empty
environment (`healthcheck` reads `LICTOR_ADDR`), `backup`, `restore` and `revoke` need `LICTOR_DB`,
`issue` needs the SMTP variables unless `--no-mail` is given, `send-restore` needs the SMTP variables,
`LICTOR_PUBLIC_URL`, `LICTOR_PRODUCTS` and `LICTOR_APPS`. `issue` (without `--no-mail`) and `send-restore`
also read `LICTOR_SUPPORT_EMAIL` and `LICTOR_SELLER_INFO` for the e-mail text and fail with a clear message if
they are invalid; `issue --no-mail` never reads them.

## Legal footer and contact

Three optional variables add seller information to every web page (a footer below the content) and to the
end of every e-mail. When all three are empty, pages and e-mails are exactly the same as without them.

| Variable | Format | Shown as |
|---|---|---|
| `LICTOR_LEGAL_LINKS` | `Name\|https://url;Name2\|https://url2` | footer links (open in a new tab) |
| `LICTOR_SELLER_INFO` | one line, 1 to 200 characters | "Продавец: ..." in the footer, a line at the end of e-mails |
| `LICTOR_SUPPORT_EMAIL` | plain ASCII address | "Поддержка: ..." (a `mailto:` link) in the footer, a line at the end of e-mails |

Example (neutral values):

```
LICTOR_LEGAL_LINKS='Terms|https://example.com/terms;Privacy|https://example.com/privacy'
LICTOR_SELLER_INFO='Seller Name, Example City'
LICTOR_SUPPORT_EMAIL=support@example.com
```

Rules (the server refuses to start with a message that names the variable, never the value):

- Links: at most 6, at most 2000 bytes in total; the name has 1 to 40 characters (any language), the URL is an
  absolute `https://` URL with a host, up to 300 bytes, without spaces and without a user name or password.
  `http:`, `javascript:`, `data:`, `mailto:` and `//host` are refused. The first `|` splits the name from the
  URL; a second `|` is not allowed. Empty items between `;` are skipped.
- None of the three values may contain a single or double quote, a backslash, a semicolon (inside a name, URL
  or the seller line), control characters, line breaks, or invisible direction-control characters. The quote
  and semicolon limits come from how `.env` files are read by Docker Compose and systemd. If a URL needs `$`,
  write it twice (`$$`) in a Compose `.env` file. Use typographic quotes (`«` `»`) instead of `"` in
  `LICTOR_SELLER_INFO`.
- `LICTOR_SUPPORT_EMAIL` is checked strictly (`local@domain.tld` with letters, digits and `._+-`), so that it
  can be put into a `mailto:` link safely. Internationalized (non-ASCII) addresses are not supported.
- E-mails get a block after a `--` line (no trailing space, on purpose): the support line and the seller line.
  The subject does not change.

Payment providers and stores may require the seller's details, the offer and the refund rules to be
visible to the buyer; check the requirements of your payment provider's moderation and publish the
documents at the links you configure.

## Apps

One server can serve several Android apps. `LICTOR_APPS` is a JSON array on one line (wrap it in single
quotes in `.env`):

```
LICTOR_APPS='[{"id":"app1","name":"Example App","package":"com.example.app","product":"premium","sha256":["AA:BB:...:FF"]}]'
```

| field | meaning |
|---|---|
| `id` | `^[a-z0-9_-]{1,32}$`; the app sends it as `app_id` in `flow/start` |
| `name` | shown on pages and in e-mails (no single quote) |
| `package` | Android package name (for App Links) |
| `product` | a product from `LICTOR_PRODUCTS`; one app per product (a license belongs to a product) |
| `sha256` | one or more signing-certificate fingerprints, `AA:BB:...` (32 bytes) |

Several apps on one server share the signing key and the database. Give each app its own `id` and its own
product (by convention `<appId>-full`: `app1-full`, `app2-full`), and declare separate App Links for each:

```
LICTOR_PRODUCTS='app1-full:100.00:RUB:First app premium;app2-full:150.00:RUB:Second app premium'
LICTOR_APPS='[{"id":"app1","name":"First App","package":"com.example.app1","product":"app1-full","sha256":["AA:BB:...:FF"]},{"id":"app2","name":"Second App","package":"com.example.app2","product":"app2-full","sha256":["AA:BB:...:FF"]}]'
```

Each app passes its own `id` as `appId` to the library. A license belongs to a product, so a purchase of one app
does not unlock the other.

`LICTOR_PRODUCTS` stays the source of price, currency and description. The server fails to start on a
duplicate id or product, an unknown product or a malformed fingerprint.

## Domain and App Links

Run the server on its own sub-domain (for example `license.example.com`), not under a path prefix:
Android reads `/.well-known/assetlinks.json` from the root of the host and verifies the App Link
by host. The server builds `assetlinks.json` from `LICTOR_APPS`, one entry per app.

The "Open the app" button of the pages points to `https://license.example.com/open/<app_id>` (for example
`/open/app1` and `/open/app2`), so with several apps each one gets its own link. `<app_id>` is the `id` from
`LICTOR_APPS` and is lower case (`/open/APP1` is a 404; an unknown id is a 404 as well). Every app declares only its own
exact path, `android:path="/open/app1"`, in its manifest (see the Android library documentation). The plain `/open`
page still exists as a fallback. Apps with an older manifest that declares only `/open` do not intercept
`/open/<app_id>`: the link then opens in the browser, and the app picks the result up by polling when it comes to
the foreground. During the transition an app may declare both paths.

The fingerprints in `LICTOR_APPS` must match the certificate that signs the APK users actually install.
For an app distributed through RuStore that is the signing certificate shown in the RuStore console,
not a debug key. Check the file after every change:

```sh
curl -i https://license.example.com/.well-known/assetlinks.json   # 200, JSON, no redirects
```

Generate a signing key: `docker run --rm ghcr.io/darmoise/lictor-server:vX.Y.Z keygen`. The key goes
to stdout as `LICTOR_SIGNING_KEY=...`; the public key and `kid` go to stderr.

### Signing key: keep it, do not change it

**Changing `LICTOR_SIGNING_KEY` makes every issued token invalid.** The server has no key rotation and does not
accept two keys. The public key is built into the client apps (it is served at `/v1/pubkey`, and the app is
configured with a copy). Therefore:

- Store the key separately from the database and its backups (a password manager or a secrets store). A backup
  of the database alone cannot bring the service back with the same tokens; losing the key means changing it.
- If the key is lost or leaked, the only way out is a new key: release a new version of every client app with the
  new public key, switch the server to the new key, and ask users to press "Restore purchase" in the app (their
  licenses stay in the database; only the tokens are re-issued). Until an app is updated, it rejects tokens
  signed by the new key.
- Do not change the key to "refresh" it: there is nothing to gain and every user would have to restore.

## Reverse proxy

The service speaks plain HTTP. Put it behind any reverse proxy that terminates TLS, on a dedicated
sub-domain. The proxy must:

- pass the client address to the server in `X-Forwarded-For`, appending it on the right (the server uses
  the rightmost entry when `LICTOR_TRUSTED_PROXY=true`, the Compose default);
- pass the `Host` header and forward the full request path without rewriting or trimming it
  (`/f/...`, `/c/...`, `/paid/...`, `/v1/...`, `/.well-known/assetlinks.json`);
- be the only way to reach the service: publish the port on `127.0.0.1` only (as Compose does) or keep
  it in an internal network without a published port.

**Never expose the service port directly to the internet with `LICTOR_TRUSTED_PROXY=true`**: a client
could choose its own IP and bypass rate limits. Without any proxy set `LICTOR_TRUSTED_PROXY=false`.

The paths `/c/<token>` and `/paid/<id>/<secret>` contain secrets. The server never logs them; do not log
them in the proxy either (use a log filter or a format without the URI for this host).

### Caddy

```
license.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

By default Caddy sets or extends `X-Forwarded-For` and ignores the value of that header in the incoming
request, so a client cannot spoof it. (Trust is only given to addresses listed in `trusted_proxies`, set
with the global option `servers { trusted_proxies static ... }`; you need it only when a CDN or another
proxy sits in front of Caddy.) When clients connect to Caddy directly, the header holds the real client
address.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name license.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

`$proxy_add_x_forwarded_for` appends the connecting address to whatever the client sent; the rightmost
entry, the one nginx added, is the one the server uses. If another proxy or a CDN sits in front of
nginx, make sure it, not the client, supplies the leftmost entries.

### Proxy in Docker

When the proxy runs as a container, share an external network and do not publish the service port.
Create the network once (`docker network create edge`), put the proxy container into it, and add this
`compose.override.yaml` next to `compose.yaml` (`!reset` needs Docker Compose 2.24 or newer; with an
older version delete the `ports` block from `compose.yaml` by hand):

```yaml
services:
  lictor:
    ports: !reset []
    networks:
      edge:
        aliases: [lictor-license]
networks:
  edge:
    external: true
    name: edge
```

Then point the proxy at the alias instead of `127.0.0.1`:

- Caddy: `reverse_proxy lictor-license:8080`
- nginx: `proxy_pass http://lictor-license:8080;`

The alias `lictor-license` avoids clashes with other projects on the same network. `LICTOR_TRUSTED_PROXY`
stays `true`. Without the published port `bootstrap.sh` cannot read the public key from `127.0.0.1`;
use `docker compose exec lictor /lictor healthcheck` and `curl https://license.example.com/v1/pubkey`.

Check which client addresses arrive: Docker's userland proxy (especially with IPv6 or rootless Docker)
can show your proxy the address of the bridge gateway instead of the client. Look at the proxy's access
log; if every request shows the gateway address, all clients share one rate-limit budget.

### Shared proxy

The server can sit behind a reverse proxy that already serves other sites on the same host.
Publish the port on `127.0.0.1:${LICTOR_PORT}` (as Compose does) and point the proxy there; set
`LICTOR_TRUSTED_PROXY=true` only when the port cannot be reached from outside except through the proxy.

## YooKassa webhook

In the YooKassa dashboard, add a notification for the event `payment.succeeded` pointing to
`https://license.example.com/v1/webhooks/yookassa`. Payments are created by the server from the web page
(`POST /f/<id>/pay`), with `capture: true`, the flow id as the idempotence key and the return URL
`<LICTOR_PUBLIC_URL>/paid/<flow_id>/<secret>`. If a webhook is late, the return page re-reads the payment
itself (at most every 3 seconds per flow). The server does not trust the request body: it reads
only the payment id and re-fetches the payment from the YooKassa API before issuing anything. It
issues a license only when the payment is `succeeded` and paid, the amount and currency equal the
configured product price, and the metadata set by the server when it created the payment is present. Duplicates are
harmless (`UNIQUE(source, source_ref)`). The money is accepted even if the flow expired: the license is
created and the buyer gets the purchase e-mail without a code (restore works as usual). Refunds are not automated: revoke manually with `revoke`.

The webhook has no password: YooKassa does not sign notifications and does not send basic-auth credentials, so do
not put a login or password into the URL (use exactly `https://<host>/v1/webhooks/yookassa`). This is safe by
design: the server uses only the payment id from the body, asks the YooKassa API about the payment itself and acts only on that answer.
The endpoint is limited per client address (see "Webhook rate limit").

### Reconciliation of waiting payments

A webhook can still be lost (the server was down, the notification was not delivered). So every
`LICTOR_RECONCILE_INTERVAL` (default 60 seconds, `0` disables it; otherwise from `10s` to `1h`) the server looks at
buy flows that have a payment but are still waiting, asks YooKassa for each payment and handles the answer the
same way as the webhook and the return page do: a paid payment creates the license (once; repeated checks and a
parallel webhook are harmless), a canceled payment closes the flow, a pending one is left alone.

Limits:

- at most 50 payments are checked per pass, with a short pause between requests; a pass stops after 3 errors in a
  row (one warning line per pass), so a provider outage does not flood the log;
- flows younger than one hour are checked on every pass, older ones at most every 10 minutes; flows older than
  24 hours (or expired) are not checked; if more than 50 flows wait, the ones checked longest ago go first;
- a paid payment that does not match the configured price, currency or metadata is reported once in the log
  (error level) and re-checked at most once an hour;
- only payments that the server created itself for a flow are found: a payment that has no flow in the database
  (for example one made in the YooKassa dashboard) is not reconciled; handle it with `lictor issue`;
- the state is kept in memory; after a restart the checks start again.

## Android and certificates

The Android library supports `minSdk` 23. Devices on Android 6.0 to 7.1.0 lack some modern root certificates;
make sure the chain of your CA is trusted on the lowest Android version you support, or add the root through the
app's network security config. If a device does not trust the certificate of the server, HTTPS to it fails and the
app cannot start a purchase.

## Logs and health

Logs go to stderr as `key=value` lines; set `LICTOR_LOG_FORMAT=json` for one JSON object per line (for log
collectors). Addresses in logs are masked (`u***@example.com`); payment return secrets and links are never logged.

`GET /v1/health` answers `200 {"ok":true,"protocol":1}` when the database answers a trivial query, and
`503 {"ok":false,"protocol":1}` (plus an error line in the log) when it does not. The result is cached for 3 seconds.
`lictor healthcheck` and the Docker `HEALTHCHECK` treat any status other than 200 as unhealthy.

## CLI

With Docker:

```sh
docker compose exec lictor /lictor issue --email user@example.com --product premium --limit 3 --note "gift"
docker compose exec lictor /lictor find --email user@example.com
docker compose exec lictor /lictor send-restore --email user@example.com --app app1
docker compose exec lictor /lictor revoke --license <license-id>
docker compose exec lictor /lictor healthcheck
```

| Command | Purpose |
|---|---|
| `serve` | Run the HTTP server (default in the image). |
| `issue --email E --product P [--limit 3] [--note T] [--no-mail]` | Create a manual license; prints its id and e-mails the buyer (unless `--no-mail`). Several manual licenses per email are allowed. |
| `find --email E \| --payment ID \| --purchase REF \| --license ID` | Show licenses (id, e-mail, product, source, reference, status, created) and their devices (row id, label, last seen, revoked). |
| `set-email --license ID --email E` | Change the e-mail of a license (for example after the customer lost the mailbox). |
| `revoke --license ID [--device N]` | Revoke a license, or only one device (row id from `find`; an administrator revocation is never reclaimable). Takes effect at the next `/v1/refresh` or token expiry. |
| `send-restore --email E --app APP` | Create a restore flow on behalf of support and e-mail the confirmation link, bypassing the rate limits. The customer confirms on the page and enters the shown code or just opens the app. |
| `keygen` | Print `LICTOR_SIGNING_KEY=...`. |
| `backup --out PATH\|-` | Consistent database copy. |
| `restore --in PATH\|-` | Replace the database from a backup (service stopped). |
| `healthcheck` | Exit 0 if `/v1/health` answers (used by the Docker `HEALTHCHECK`). |

The image has no shell or curl. Diagnose with `docker compose logs lictor` and
`/lictor healthcheck`. The CLI and the server may use the same database file at the same time (WAL).

Support for a customer who lost the mailbox: ask for the date, amount and payment receipt, find the
payment with `find --payment <id>` and move the license with `set-email`, then `send-restore`.

## E-mail deliverability

Restore links and purchase e-mails must reach the inbox. Send from a domain you control and publish
SPF, DKIM and DMARC records for it (examples for `example.com`; the exact values come from your SMTP
provider):

```
example.com.                      TXT  "v=spf1 include:_spf.smtp.example.net -all"
mail._domainkey.example.com.      TXT  "v=DKIM1; k=rsa; p=<public key from your provider>"
_dmarc.example.com.               TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

Start DMARC with `p=none`, read the aggregate reports for a couple of weeks, then tighten to
`p=quarantine`. Set `SMTP_FROM` to an address of that domain (for example `noreply@example.com`) and
send a test message (`lictor issue --email <your address> ...`) to check the headers in a real mailbox.
Messages carry a `Message-ID` and an RFC 2047 subject.

## RuStore import (optional)

Purpose: let people who bought in RuStore get a license without typing an e-mail address. The app
sends `purchase_ref` (the numeric `invoiceId`) and `purchase_id` (the UUID `purchaseId`) from the
RuStore payments SDK together with its device key to `POST /v1/import/rustore` and receives a token at
once. Both identifiers are fields of the SDK `Purchase`; the `invoiceId` is a number anyone could guess,
the `purchaseId` is the secret.

What the implementation does, according to the public RuStore documentation:

- Auth: `POST {RUSTORE_API_BASE}/public/auth` with `keyId`, a timestamp and a signature (RSA PKCS#1 v1.5
  over SHA-512 of `keyId + timestamp`). The returned token is opaque, sent as the `Public-Token`
  header, and cached (it lives 900 seconds). `RUSTORE_PRIVATE_KEY` is the key from the RuStore console
  (base64 PKCS#8, or PEM).
- Purchase lookup: `GET {RUSTORE_API_BASE}/public/v2/invoices/{invoiceId}`. A purchase is accepted when
  `invoiceStatus` is `CONFIRMED` (and `appId` matches `RUSTORE_APP_ID` if set) and the returned
  `purchaseId` equals the `purchase_id` sent by the app. The product code in `order.itemCode` is mapped
  to a Lictor product by `RUSTORE_PRODUCT_MAP` (`item_code:product;...`).
- Only `SHA-256(purchase_id)` is stored. A **repeat import** (another phone, a reinstall) is answered
  without calling RuStore, by comparing that hash; a wrong `purchase_id` gives `403 purchase_not_verified`.
  The first import needs the RuStore API, later ones do not, so restoring keeps working if the store API
  becomes unavailable, as long as the app can read the ids from the store SDK.

**TLS note.** The default host is `public-api.rustore.ru`: its certificate chains to a public root (HARICA)
that the distroless image trusts, and `POST /public/auth` answers there with JSON (checked with `curl` and
`openssl s_client`). The documentation also names `public-api-m.rustore.ru`, but its certificate is issued by
the Russian Trusted Sub CA, whose root is not in the image or in common CA bundles (`curl` fails with
`unable to get local issuer certificate`). If you must use that host, add your own CA bundle to the image or
container yourself; this is not done by default. The path `/public/v2/invoices/{invoiceId}` follows the RuStore
documentation and answers `401` (not `404`) on `public-api.rustore.ru` without a valid token, but it has not been
exercised with a live key.

Not confirmed, and not verified against a live account:

- The method was written from the documentation and is covered only by tests against a fake server.
  Test with a real key before relying on it.
- The RuStore documentation describes `purchaseId` as a UUID but does not state its version, so the
  entropy of the identifier is assumed (a random UUID has 122 bits) rather than documented.
- It is not confirmed whether verification keeps working after the seller status changes.

Licenses imported from RuStore have no e-mail. They can be restored by importing the purchase again,
or by an administrator (`lictor find --purchase <invoiceId>`, then `set-email` or manual `issue`).
Anyone who knows both identifiers of a purchase can occupy a device slot of that license; this is
limited by the device limit, eviction and the limit of 5 evictions per 30 days, and `lictor revoke`
removes the license. If the SDK cannot supply the ids, the fallback is: export payments from the
RuStore console (invoices) and issue licenses by hand with `lictor issue`.

## Running without Docker

Download `lictor-linux-amd64` (or `-arm64`) from the release, verify it against `SHA256SUMS`, then:

```sh
sudo install -m 0755 lictor-linux-amd64 /usr/local/bin/lictor   # install sets the executable bit
```

(With a manual download elsewhere, run `chmod +x` first.) Example unit `/etc/systemd/system/lictor.service`:

```ini
[Unit]
Description=Lictor license server
After=network-online.target

[Service]
User=lictor
EnvironmentFile=/etc/lictor/env
Environment=LICTOR_DB=/var/lib/lictor/lictor.db
ExecStart=/usr/local/bin/lictor serve
Restart=on-failure
StateDirectory=lictor
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`/etc/lictor/env` is the same `.env` file: systemd's `EnvironmentFile=` understands the single quotes that
`bootstrap.sh` writes (`KEY='value'`), so values with spaces or JSON such as `LICTOR_APPS` work as they are.
The server itself reads only real environment variables, never a file. To run it from a shell, load the file
first: `set -a; . ./.env; set +a; ./lictor serve` (a POSIX shell strips the single quotes; unquoted values with
`$` or spaces would be interpreted by the shell). `docker run --env-file` is the exception: it keeps quotes
literally (see above), so use Compose or unquoted values there.

## Limits are weak by design

Rate limits count per IP address (IPv6 addresses per /64) in memory. Carrier-grade NAT puts many users
behind one address, and an attacker with many addresses can still enumerate e-mail addresses on the
purchase page (it says whether a license already exists, by product decision) or guess activation codes
slowly. This risk is accepted; the codes are 40 bits, valid for 24 hours, single-use, and every failed
`activate_code` and import attempt is also counted globally (2000 failures per hour block these
endpoints for everyone). That global threshold can be exhausted from a single IPv6 /56, so the fallback
path degrades under attack; the main path (`flow/claim`, which needs the 256-bit verifier) is not
affected. Activation codes are stored in plain text for 24 hours so the page and the e-mail can show
them; nothing else secret is stored in plain text (links and the verifier are stored as hashes).

Restore-letter limits are per address (1 letter per 60 seconds, 3 per hour) and only one restore link per
address is active at a time. Anyone who knows an address that holds a license can therefore spend its
letter budget or invalidate its pending link with a few requests per hour, which delays that person's
self-service restore. This cannot grant a license to the attacker (the confirmation page needs a click by
the mailbox owner), it is only a nuisance. The workaround is `lictor send-restore`, which bypasses the
limits; see the CLI section.

## Webhook rate limit

`POST /v1/webhooks/yookassa` is limited to 300 requests per hour per client address (IPv6 per /64), counting
valid and invalid requests alike, because every accepted webhook makes an outgoing request to the YooKassa API
with the shop credentials. Over the limit the server answers `429` without any outgoing request. Behind a proxy
the address follows the `LICTOR_TRUSTED_PROXY` rules (rightmost `X-Forwarded-For`); if all webhooks arrive
from one proxy address the limit applies to that address, and `LICTOR_RATE_MULT` raises it.

## Limiter memory

The in-memory rate limiter tracks at most `MaxKeys` = 200 000 keys. Under a flood of unique addresses or
verifiers the map stops growing there: expired keys are dropped first, then an arbitrary tenth of the rest
(the global failure counters of `activate_code` and import are never dropped). Measured, about 200 000
keys cost roughly 100-120 MB of RSS. The ceiling is a constant in `internal/ratelimit`; changing it needs a
rebuild (it is not configurable by an environment variable).

## Tests of the mail path

`SMTP.Send` is tested automatically against a local fake server: the EHLO name (the domain of `SMTP_FROM`),
envelope, quoted-printable body, RFC 2047 subject, implicit TLS with a self-signed certificate, STARTTLS with
`AUTH PLAIN`, and server errors. Real providers (certificates, DKIM, deliverability) are not covered; send a
test message with `lictor issue` after configuring SMTP.

## Limits and notes

- The web pages are sent with `Referrer-Policy: no-referrer`, so browsers post their own forms with `Origin: null`; the CSRF check accepts it. A request with neither `Sec-Fetch-Site` nor `Origin` is also accepted (non-browser clients). Residual risk: an old browser without `Sec-Fetch-Site` that sends `Origin: null` from a sandboxed context passes the check; unguessable flow ids and the per-IP limits on form posts limit the damage.
- One process only. SQLite and in-memory rate limits do not support running several replicas.
- Time is UTC, stored as unix seconds. Rate limits and unsent e-mails do not survive a restart.
- A failed e-mail is only logged; the buyer can still use the activation code shown on the payment page or restore the purchase.
- Revocation and eviction reach a device at its next refresh or at token expiry.
