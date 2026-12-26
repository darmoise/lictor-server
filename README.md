# Lictor server

Lictor is a small open-source license server for Android apps.

- The app has no e-mail field, no account and no sign-in. It starts a *flow* and opens a small web page
  of the server in the browser; the e-mail address is typed there, as in any web shop.
- Payments through YooKassa on that page (the server re-checks every payment through the API).
- Restore by an e-mail link that must be confirmed with a button; an activation code as a fallback.
- Ed25519 tokens that apps verify offline, bound to a device key; up to 3 devices per license by
  default; an evicted device can reclaim its slot with a signature.
- Import of RuStore purchases (no e-mail needed) and manual licenses through a CLI.
- Several apps per server (one signing key, an app id and a product `<appId>-full` for each); Android App Links
  `/open/<app_id>` served from the same host, behind a shared reverse proxy if you have one.
- Re-checks waiting payments in the background, so a lost webhook does not lose a purchase.
- Optional legal footer and support contact on pages and e-mails; optional JSON logs.
- One static binary, one SQLite file, one Go dependency ([modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite)).

Deploy in minutes with Docker: see [docs/README.md](docs/README.md) (Quick deploy).
The wire protocol, token format and test vectors are in [protocol/](protocol/README.md).

## Build and test

```sh
go vet ./...
go test ./...
CGO_ENABLED=0 go build -o lictor ./cmd/lictor
sh test/bootstrap_test.sh
```

`make docker` builds `dist/` binaries and the image. `go test -race ./...` needs cgo.

## Layout

```
cmd/lictor/    CLI and server entry point
internal/      config, store (SQLite), token, api, pay, mail (templates), migrate, ratelimit
web/           embedded HTML templates (Russian) and the stylesheet
protocol/      API spec, token format, test vectors, protocol version
docs/          operations guide
bootstrap.sh   quick deploy script (Docker Compose)
```

## License

MIT, see [LICENSE](LICENSE).
