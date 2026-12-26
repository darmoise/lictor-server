package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/darmoise/lictor-server/internal/api"
	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/migrate"
	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

const usage = `usage: lictor <command> [flags]

commands:
  serve         run the HTTP server
  issue         --email E --product P [--limit 3] [--note T] [--no-mail]
  revoke        --license ID [--device N]
  find          --email E | --payment ID | --purchase REF | --license ID
  set-email     --license ID --email E
  send-restore  --email E --app APP   send a restore-confirmation e-mail on behalf of support
  keygen        print a new LICTOR_SIGNING_KEY line
  backup        --out PATH|-   consistent database copy ("-" writes to stdout)
  restore       --in PATH|-    replace the database with a backup (stop the server first)
  healthcheck   exit 0 if the local server answers /v1/health
`

type env struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv config.Getenv
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv config.Getenv) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	e := env{stdin, stdout, stderr, getenv}
	var err error
	switch args[0] {
	case "serve":
		err = e.serve()
	case "issue":
		err = e.issue(args[1:])
	case "revoke":
		err = e.revoke(args[1:])
	case "find":
		err = e.find(args[1:])
	case "set-email":
		err = e.setEmail(args[1:])
	case "send-restore":
		err = e.sendRestore(args[1:])
	case "keygen":
		err = e.keygen()
	case "backup":
		err = e.backup(args[1:])
	case "restore":
		err = e.restore(args[1:])
	case "healthcheck":
		err = e.healthcheck()
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func (e env) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

// newLogger builds the server logger: key=value text (default) or JSON lines.
func newLogger(format string, w io.Writer) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

func (e env) serve() error {
	cfg, err := config.Load(e.getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogFormat, e.stderr)
	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()

	d := api.Deps{
		Cfg: cfg, Store: st, Log: log,
		Mailer: &mail.SMTP{Host: cfg.SMTP.Host, Port: cfg.SMTP.Port, User: cfg.SMTP.User, Pass: cfg.SMTP.Pass, From: cfg.SMTP.From, TLS: cfg.SMTP.TLS},
		Pay: &pay.Yookassa{Base: cfg.Yookassa.APIBase, ShopID: cfg.Yookassa.ShopID, SecretKey: cfg.Yookassa.SecretKey,
			ReceiptMode: cfg.Yookassa.ReceiptMode, VatCode: cfg.Yookassa.VatCode},
	}
	if cfg.RuStore.Enabled() {
		d.Import = &migrate.RuStore{Base: cfg.RuStore.APIBase, KeyID: cfg.RuStore.KeyID, PrivateKey: cfg.RuStore.PrivateKey, AppID: cfg.RuStore.AppID}
	}
	app := api.New(d)
	srv := &http.Server{
		Addr: cfg.Addr, Handler: app.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	app.RunReconciler(ctx, cfg.ReconcileInterval)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("lictor started", "version", version, "addr", cfg.Addr, "protocol", token.ProtocolVersion,
		"kid", token.KID(cfg.SigningKey.Public().(ed25519.PublicKey)), "rustore", cfg.RuStore.Enabled(),
		"reconcile", cfg.ReconcileInterval.String())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("http shutdown", "err", err)
	}
	app.Wait(sctx)
	return nil
}

func (e env) openExisting() (*store.Store, error) {
	path := config.DBPath(e.getenv)
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("database %s not found (check LICTOR_DB)", path)
	}
	return store.Open(path)
}

func (e env) issue(args []string) error {
	fs := e.flags("issue")
	email := fs.String("email", "", "customer email")
	product := fs.String("product", "", "product id")
	limit := fs.Int("limit", 3, "device limit")
	note := fs.String("note", "", "internal note")
	noMail := fs.Bool("no-mail", false, "do not send the notification email")
	if err := fs.Parse(args); err != nil {
		return err
	}
	em := store.NormalizeEmail(*email)
	if em == "" || !strings.Contains(em, "@") || *product == "" || *limit < 1 {
		return errors.New("--email, --product and --limit >= 1 are required")
	}
	if raw := e.getenv("LICTOR_PRODUCTS"); strings.TrimSpace(raw) != "" {
		products, err := config.ParseProducts(raw)
		if err != nil {
			return err
		}
		if _, ok := products[*product]; !ok {
			return fmt.Errorf("unknown product %q (not in LICTOR_PRODUCTS)", *product)
		}
	}
	var mailer *mail.SMTP
	var legal config.Legal
	if !*noMail {
		var err error
		if legal, err = config.LoadLegal(e.getenv); err != nil {
			return err
		}
		s, err := config.ParseSMTP(e.getenv)
		if err != nil {
			return fmt.Errorf("SMTP is not configured (%v); use --no-mail to skip the email", err)
		}
		mailer = &mail.SMTP{Host: s.Host, Port: s.Port, User: s.User, Pass: s.Pass, From: s.From, TLS: s.TLS}
	}
	st, err := store.Open(config.DBPath(e.getenv))
	if err != nil {
		return err
	}
	defer st.Close()
	id := store.NewID()
	if _, err := st.InsertLicense(context.Background(), store.License{
		ID: id, Email: em, Product: *product, DeviceLimit: *limit, Source: "manual", SourceRef: store.NewID(), Note: *note, CreatedAt: store.Now(),
	}); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, id)
	if mailer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		subj, body, err := mail.Message("issued", mail.WithContact(map[string]string{"App": e.appNameFor(*product)}, legal.SupportEmail, legal.SellerInfo))
		if err != nil {
			return err
		}
		if err := mailer.Send(ctx, em, subj, body); err != nil {
			return fmt.Errorf("license %s created, but the email failed: %w", id, err)
		}
	}
	return nil
}

func (e env) revoke(args []string) error {
	fs := e.flags("revoke")
	id := fs.String("license", "", "license id")
	dev := fs.Int64("device", 0, "device row id from `find` (revoke only this device)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("--license is required")
	}
	st, err := e.openExisting()
	if err != nil {
		return err
	}
	defer st.Close()
	if *dev != 0 {
		if err := st.RevokeDevice(context.Background(), *id, *dev); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("device %d of license %s not found", *dev, *id)
			}
			return err
		}
		fmt.Fprintln(e.stdout, "revoked device", *dev, "of", *id)
		return nil
	}
	if err := st.RevokeLicense(context.Background(), *id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("license %s not found", *id)
		}
		return err
	}
	fmt.Fprintln(e.stdout, "revoked", *id)
	return nil
}

func (e env) find(args []string) error {
	fs := e.flags("find")
	email := fs.String("email", "", "customer e-mail")
	payment := fs.String("payment", "", "YooKassa payment id")
	purchase := fs.String("purchase", "", "RuStore invoiceId")
	lic := fs.String("license", "", "license id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := store.FindQuery{Email: *email, PaymentID: *payment, Purchase: *purchase, LicenseID: *lic}
	if *email == "" && *payment == "" && *purchase == "" && *lic == "" {
		return errors.New("one of --email, --payment, --purchase, --license is required")
	}
	st, err := e.openExisting()
	if err != nil {
		return err
	}
	defer st.Close()
	found, err := st.FindLicenses(context.Background(), q)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		fmt.Fprintln(e.stdout, "no licenses found")
		return nil
	}
	ts := func(v int64) string {
		if v == 0 {
			return "-"
		}
		return time.Unix(v, 0).UTC().Format(time.RFC3339)
	}
	for _, f := range found {
		l := f.License
		fmt.Fprintf(e.stdout, "license %s email=%s product=%s source=%s ref=%s status=%s created=%s limit=%d\n",
			l.ID, l.Email, l.Product, l.Source, l.SourceRef, l.Status, ts(l.CreatedAt), l.DeviceLimit)
		for _, d := range f.Devices {
			fmt.Fprintf(e.stdout, "  device %d label=%q last_seen=%s revoked=%s\n", d.ID, d.Label, ts(d.LastSeenAt), ts(d.RevokedAt))
		}
	}
	return nil
}

func (e env) setEmail(args []string) error {
	fs := e.flags("set-email")
	id := fs.String("license", "", "license id")
	email := fs.String("email", "", "new e-mail")
	if err := fs.Parse(args); err != nil {
		return err
	}
	em := store.NormalizeEmail(*email)
	if *id == "" || em == "" || !strings.Contains(em, "@") {
		return errors.New("--license and --email are required")
	}
	st, err := e.openExisting()
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.SetEmail(context.Background(), *id, em); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("license %s not found", *id)
		}
		return err
	}
	fmt.Fprintln(e.stdout, "updated", *id)
	return nil
}

// appNameFor returns the display name of the app that sells product (LICTOR_APPS is optional here).
func (e env) appNameFor(product string) string {
	if raw := e.getenv("LICTOR_APPS"); strings.TrimSpace(raw) != "" {
		var apps []config.App
		if json.Unmarshal([]byte(raw), &apps) == nil {
			for _, a := range apps {
				if a.Product == product {
					return a.Name
				}
			}
		}
	}
	return product
}

// sendRestore creates a restore flow on behalf of support and e-mails the confirmation link.
func (e env) sendRestore(args []string) error {
	fs := e.flags("send-restore")
	email := fs.String("email", "", "customer e-mail")
	appID := fs.String("app", "", "app id from LICTOR_APPS")
	if err := fs.Parse(args); err != nil {
		return err
	}
	em := store.NormalizeEmail(*email)
	if em == "" || !strings.Contains(em, "@") || *appID == "" {
		return errors.New("--email and --app are required")
	}
	pub, err := config.ParsePublicURL(e.getenv("LICTOR_PUBLIC_URL"))
	if err != nil {
		return err
	}
	smtpCfg, err := config.ParseSMTP(e.getenv)
	if err != nil {
		return fmt.Errorf("SMTP is not configured: %v", err)
	}
	legal, err := config.LoadLegal(e.getenv)
	if err != nil {
		return err
	}
	products, err := config.ParseProducts(e.getenv("LICTOR_PRODUCTS"))
	if err != nil {
		return err
	}
	apps, err := config.ParseApps(e.getenv("LICTOR_APPS"), products)
	if err != nil {
		return err
	}
	var app *config.App
	for i := range apps {
		if apps[i].ID == *appID {
			app = &apps[i]
		}
	}
	if app == nil {
		return fmt.Errorf("unknown app %q", *appID)
	}
	st, err := store.Open(config.DBPath(e.getenv))
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	has, err := st.HasActiveLicense(ctx, em, app.Product)
	if err != nil {
		return err
	}
	if !has {
		return fmt.Errorf("no active %s license for %s", app.Product, em)
	}
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	ch := sha256.Sum256(rnd[:])
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return err
	}
	tokStr := token.B64(tok)
	cs := sha256.Sum256([]byte(tokStr))
	now := store.Now()
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	f := store.Flow{ID: token.B64(idBytes), AppID: app.ID, Kind: store.KindRestore, State: store.StateEmailSent, Challenge: ch[:],
		DeviceLabel: "support", ByAdmin: true, Email: em, ConfirmHash: cs[:], CreatedAt: now, ExpiresAt: now + store.FlowTTL}
	if err := st.StartFlow(ctx, f); err != nil {
		return err
	}
	u, _ := url.Parse(pub)
	subj, body, err := mail.Message("restore", mail.WithContact(map[string]string{"App": app.Name, "Link": pub + "/c/" + tokStr, "Host": u.Host}, legal.SupportEmail, legal.SellerInfo))
	if err != nil {
		return err
	}
	m := &mail.SMTP{Host: smtpCfg.Host, Port: smtpCfg.Port, User: smtpCfg.User, Pass: smtpCfg.Pass, From: smtpCfg.From, TLS: smtpCfg.TLS}
	sctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := m.Send(sctx, em, subj, body); err != nil {
		return fmt.Errorf("the email failed: %w", err)
	}
	fmt.Fprintln(e.stdout, "sent")
	return nil
}

func (e env) keygen() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "LICTOR_SIGNING_KEY=%s\n", base64.StdEncoding.EncodeToString(priv.Seed()))
	fmt.Fprintf(e.stderr, "public_key=%s\nkid=%s\n", base64.StdEncoding.EncodeToString(pub), token.KID(pub))
	return nil
}

func (e env) backup(args []string) error {
	fs := e.flags("backup")
	out := fs.String("out", "", "destination file, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required (a new file path, or - for stdout)")
	}
	st, err := e.openExisting()
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if *out != "-" {
		if _, err := os.Stat(*out); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite", *out)
		}
		return st.Backup(ctx, *out)
	}
	dir, err := os.MkdirTemp("", "lictor-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	tmp := filepath.Join(dir, "backup.db")
	if err := st.Backup(ctx, tmp); err != nil {
		return err
	}
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(e.stdout, f)
	return err
}

func (e env) restore(args []string) error {
	fs := e.flags("restore")
	in := fs.String("in", "", "backup file, or - for stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("--in is required (a backup file path, or - for stdin)")
	}
	var src io.Reader = e.stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}
	target := config.DBPath(e.getenv)
	tmp, err := os.CreateTemp(filepath.Dir(target), ".restore-*.db")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { removeDB(tmpName) }()
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", "file:"+tmpName)
	if err != nil {
		return err
	}
	var res string
	err = db.QueryRow("PRAGMA integrity_check").Scan(&res)
	if err == nil && res == "ok" {
		var n int
		err = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'licenses'").Scan(&n)
		if err == nil && n != 1 {
			err = errors.New("not a Lictor database")
		}
	} else if err == nil {
		err = fmt.Errorf("integrity check failed: %s", res)
	}
	db.Close()
	if err != nil {
		return fmt.Errorf("backup is not usable: %w", err)
	}
	// Remove -wal/-shm of the temp copy and of the target, then swap atomically.
	os.Remove(tmpName + "-wal")
	os.Remove(tmpName + "-shm")
	os.Remove(target + "-wal")
	os.Remove(target + "-shm")
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	fmt.Fprintln(e.stderr, "restored", target)
	return nil
}

func removeDB(p string) {
	os.Remove(p)
	os.Remove(p + "-wal")
	os.Remove(p + "-shm")
}

func (e env) healthcheck() error {
	host, port, err := net.SplitHostPort(config.Addr(e.getenv))
	if err != nil {
		return fmt.Errorf("invalid LICTOR_ADDR: %w", err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/v1/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health returned status %d", resp.StatusCode)
	}
	return nil
}
