package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/store"
)

func envFn(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func runCLI(args []string, stdin string, env map[string]string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, strings.NewReader(stdin), &o, &e, envFn(env))
	return code, o.String(), e.String()
}

func TestKeygenEmptyEnv(t *testing.T) {
	code, out, errOut := runCLI([]string{"keygen"}, "", nil)
	if code != 0 {
		t.Fatal(code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "LICTOR_SIGNING_KEY=") || len(strings.TrimPrefix(lines[0], "LICTOR_SIGNING_KEY=")) != 44 {
		t.Fatalf("stdout must be exactly one 44-char key line, got %q", out)
	}
	if !strings.Contains(errOut, "public_key=") || !strings.Contains(errOut, "kid=") || strings.Contains(errOut, strings.TrimPrefix(lines[0], "LICTOR_SIGNING_KEY=")) {
		t.Fatalf("stderr: %q", errOut)
	}
}

func TestServeFailsWithoutEnv(t *testing.T) {
	code, _, errOut := runCLI([]string{"serve"}, "", map[string]string{"YOOKASSA_SECRET_KEY": "CHANGE_ME", "LICTOR_SIGNING_KEY": "super-secret-value"})
	if code != 1 || !strings.Contains(errOut, "LICTOR_SIGNING_KEY") || !strings.Contains(errOut, "YOOKASSA_SHOP_ID") {
		t.Fatalf("%d %q", code, errOut)
	}
	if strings.Contains(errOut, "super-secret-value") {
		t.Fatal("secret leaked into the error message")
	}
}

func TestHealthcheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			w.Write([]byte(`{"ok":true,"protocol":1}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	for _, addr := range []string{"127.0.0.1:" + port, ":" + port, "0.0.0.0:" + port, "[::]:" + port} {
		if code, _, errOut := runCLI([]string{"healthcheck"}, "", map[string]string{"LICTOR_ADDR": addr}); code != 0 {
			t.Errorf("addr %s: code %d %s", addr, code, errOut)
		}
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"ok":false,"protocol":1}`))
	}))
	defer bad.Close()
	_, badPort, _ := net.SplitHostPort(strings.TrimPrefix(bad.URL, "http://"))
	if code, _, errOut := runCLI([]string{"healthcheck"}, "", map[string]string{"LICTOR_ADDR": "127.0.0.1:" + badPort}); code != 1 || !strings.Contains(errOut, "503") {
		t.Errorf("a 503 must fail the check: %d %s", code, errOut)
	}
	// Nothing listens here.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, deadPort, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	if code, _, _ := runCLI([]string{"healthcheck"}, "", map[string]string{"LICTOR_ADDR": "127.0.0.1:" + deadPort}); code != 1 {
		t.Errorf("dead server: code %d", code)
	}
}

func TestIssueRevoke(t *testing.T) {
	db := filepath.Join(t.TempDir(), "l.db")
	env := map[string]string{"LICTOR_DB": db}
	code, out, errOut := runCLI([]string{"issue", "--email", "User@Example.com", "--product", "premium", "--no-mail", "--note", "gift"}, "", env)
	if code != 0 {
		t.Fatal(code, errOut)
	}
	id := strings.TrimSpace(out)
	// A second manual license for the same email is allowed.
	if code, _, errOut := runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium", "--no-mail"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	// Mail requires SMTP configuration.
	if code, _, errOut := runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium"}, "", env); code != 1 || !strings.Contains(errOut, "SMTP") {
		t.Fatalf("%d %q", code, errOut)
	}
	st, _ := store.Open(db)
	defer st.Close()
	ctx := context.Background()
	if has, _ := st.HasActiveLicense(ctx, "user@example.com", "premium"); !has {
		t.Fatal("license missing")
	}
	// Register a device directly so refresh has something to check.
	raw, _ := sql.Open("sqlite", "file:"+db)
	defer raw.Close()
	if _, err := raw.Exec("INSERT INTO devices (license_id, device_pubkey, activated_at, last_seen_at) VALUES (?, x'0102', 1, 1)", id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Refresh(ctx, id, []byte{1, 2}, 5); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI([]string{"revoke", "--license", id}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	if _, _, err := st.Refresh(ctx, id, []byte{1, 2}, 6); err != store.ErrLicenseRevoked {
		t.Fatalf("refresh after revoke: %v", err)
	}
	if code, _, _ := runCLI([]string{"revoke", "--license", "no-such-id"}, "", env); code != 1 {
		t.Fatal("unknown license must fail")
	}
}

func TestFindSetEmailRevokeDevice(t *testing.T) {
	db := filepath.Join(t.TempDir(), "l.db")
	env := map[string]string{"LICTOR_DB": db}
	_, out, _ := runCLI([]string{"issue", "--email", "User@Example.com", "--product", "premium", "--no-mail"}, "", env)
	id := strings.TrimSpace(out)
	raw, _ := sql.Open("sqlite", "file:"+db)
	defer raw.Close()
	raw.Exec("INSERT INTO devices (license_id, device_pubkey, label, activated_at, last_seen_at) VALUES (?, x'0102', 'Pixel', 1, 1)", id)
	raw.Exec("INSERT INTO licenses (id, email, product, source, source_ref, created_at) VALUES ('p1', '', 'premium', 'yookassa', 'pay-77', 1)")
	raw.Exec("INSERT INTO licenses (id, email, product, source, source_ref, created_at) VALUES ('r1', '', 'premium', 'rustore', '1001', 1)")

	for _, q := range [][]string{{"--email", "user@example.com"}, {"--license", id}} {
		code, out, errOut := runCLI(append([]string{"find"}, q...), "", env)
		if code != 0 || !strings.Contains(out, id) || !strings.Contains(out, "email=user@example.com") || !strings.Contains(out, "device 1 label=\"Pixel\"") {
			t.Fatalf("find %v: %d %q %q", q, code, out, errOut)
		}
	}
	if _, out, _ := runCLI([]string{"find", "--payment", "pay-77"}, "", env); !strings.Contains(out, "source=yookassa ref=pay-77") {
		t.Fatalf("find by payment: %q", out)
	}
	if _, out, _ := runCLI([]string{"find", "--purchase", "1001"}, "", env); !strings.Contains(out, "source=rustore ref=1001") {
		t.Fatalf("find by purchase: %q", out)
	}
	if _, out, _ := runCLI([]string{"find", "--email", "nobody@example.com"}, "", env); !strings.Contains(out, "no licenses found") {
		t.Fatalf("%q", out)
	}
	if code, _, _ := runCLI([]string{"find"}, "", env); code != 1 {
		t.Fatal("find without a selector must fail")
	}
	if code, _, errOut := runCLI([]string{"set-email", "--license", id, "--email", "New@Example.com"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	if _, out, _ := runCLI([]string{"find", "--email", "new@example.com"}, "", env); !strings.Contains(out, id) {
		t.Fatalf("set-email: %q", out)
	}
	// Revoking one device leaves the license active; the device is never reclaimable.
	if code, _, errOut := runCLI([]string{"revoke", "--license", id, "--device", "1"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	st, _ := store.Open(db)
	defer st.Close()
	if _, reclaimable, err := st.Refresh(context.Background(), id, []byte{1, 2}, store.Now()); err != store.ErrDeviceRevoked || reclaimable {
		t.Fatalf("device revoke: %v %v", err, reclaimable)
	}
	if has, _ := st.HasActiveLicense(context.Background(), "new@example.com", "premium"); !has {
		t.Fatal("the license must stay active")
	}
	if code, _, _ := runCLI([]string{"revoke", "--license", id, "--device", "99"}, "", env); code != 1 {
		t.Fatal("unknown device must fail")
	}
}

func TestBackupToFile(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "l.db")
	env := map[string]string{"LICTOR_DB": db}
	runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium", "--no-mail"}, "", env)
	out := filepath.Join(dir, "b.db")
	if code, _, errOut := runCLI([]string{"backup", "--out", out}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	checkLicenses(t, out, 1)
	if code, _, errOut := runCLI([]string{"backup", "--out", out}, "", env); code != 1 || !strings.Contains(errOut, "overwrite") {
		t.Fatalf("must refuse to overwrite: %d %q", code, errOut)
	}
	if code, _, _ := runCLI([]string{"backup", "--out", filepath.Join(dir, "x.db")}, "", map[string]string{"LICTOR_DB": filepath.Join(dir, "missing.db")}); code != 1 {
		t.Fatal("missing database must fail")
	}
}

func checkLicenses(t *testing.T, path string, want int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM licenses").Scan(&n); err != nil || n != want {
		t.Fatalf("licenses in %s: %d %v (want %d)", path, n, err, want)
	}
}

func TestBackupStdoutRestore(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "data", "lictor.db")
	os.MkdirAll(filepath.Dir(db), 0o755)
	env := map[string]string{"LICTOR_DB": db}
	runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium", "--no-mail"}, "", env)

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	code, dump, errOut := runCLI([]string{"backup", "--out", "-"}, "", env)
	if code != 0 {
		t.Fatal(code, errOut)
	}
	if !strings.HasPrefix(dump, "SQLite format 3\x00") {
		t.Fatal("stdout must contain only the SQLite database")
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}

	// Add more data, then restore the earlier backup over it.
	runCLI([]string{"issue", "--email", "second@example.com", "--product", "premium", "--no-mail"}, "", env)
	checkLicenses(t, db, 2)
	os.WriteFile(db+"-wal", []byte("stale"), 0o600)
	os.WriteFile(db+"-shm", []byte("stale"), 0o600)
	if code, _, errOut := runCLI([]string{"restore", "--in", "-"}, dump, env); code != 0 {
		t.Fatal(code, errOut)
	}
	for _, s := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(db + s); err == nil {
			t.Errorf("%s must be removed", s)
		}
	}
	checkLicenses(t, db, 1)
	entries, _ := os.ReadDir(filepath.Dir(db))
	if len(entries) != 1 {
		t.Fatalf("unexpected files next to the database: %v", entries)
	}
	// Garbage is rejected and the database stays intact.
	if code, _, _ := runCLI([]string{"restore", "--in", "-"}, "this is not a database", env); code != 1 {
		t.Fatal("garbage must be rejected")
	}
	checkLicenses(t, db, 1)
	if entries, _ := os.ReadDir(filepath.Dir(db)); len(entries) != 1 {
		t.Fatalf("temp restore file left behind: %v", entries)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, _ := runCLI([]string{"bogus"}, "", nil); code != 2 {
		t.Fatal(code)
	}
	if code, _, _ := runCLI(nil, "", nil); code != 2 {
		t.Fatal(code)
	}
}

// fakeSMTP is a minimal SMTP server that records the DATA of every message.
func fakeSMTP(t *testing.T) (port string, messages func() []string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				fmt.Fprint(c, "220 fake\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						fmt.Fprint(c, "250 fake\r\n")
					case strings.HasPrefix(cmd, "DATA"):
						fmt.Fprint(c, "354 go\r\n")
						var b strings.Builder
						for {
							l, err := r.ReadString('\n')
							if err != nil || l == ".\r\n" {
								break
							}
							b.WriteString(l)
						}
						mu.Lock()
						got = append(got, b.String())
						mu.Unlock()
						fmt.Fprint(c, "250 ok\r\n")
					case strings.HasPrefix(cmd, "QUIT"):
						fmt.Fprint(c, "221 bye\r\n")
						return
					default:
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

func decodeMail(t *testing.T, raw string) (subject, body string) {
	head, rest, _ := strings.Cut(raw, "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n") {
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subject, _ = new(mime.WordDecoder).DecodeHeader(v)
		}
	}
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(rest)))
	if err != nil {
		t.Fatal(err)
	}
	return subject, string(b)
}

func mailEnv(db, port string) map[string]string {
	return map[string]string{
		"LICTOR_DB": db, "SMTP_HOST": "127.0.0.1", "SMTP_PORT": port, "SMTP_FROM": "noreply@example.com", "SMTP_TLS": "none",
		"LICTOR_PUBLIC_URL": "https://license.example.com", "LICTOR_PRODUCTS": "premium:100.00:RUB:Premium license",
		"LICTOR_APPS": `[{"id":"app1","name":"Example App","package":"com.example.app","product":"premium","sha256":["` +
			strings.TrimSuffix(strings.Repeat("AA:", 32), ":") + `"]}]`,
	}
}

func TestIssueMailAndSendRestore(t *testing.T) {
	port, messages := fakeSMTP(t)
	db := filepath.Join(t.TempDir(), "l.db")
	env := mailEnv(db, port)
	if code, _, errOut := runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	msgs := messages()
	if len(msgs) != 1 {
		t.Fatalf("mails: %d", len(msgs))
	}
	wantSubj, wantBody, _ := mail.Message("issued", map[string]string{"App": "Example App"})
	if subj, body := decodeMail(t, msgs[0]); subj != wantSubj || strings.TrimSpace(body) != strings.TrimSpace(wantBody) {
		t.Fatalf("issued mail: %q %q", subj, body)
	}
	code, _, errOut := runCLI([]string{"send-restore", "--email", "user@example.com", "--app", "app1"}, "", env)
	if code != 0 {
		t.Fatal(code, errOut)
	}
	msgs = messages()
	subj, body := decodeMail(t, msgs[1])
	if wantSubj, _, _ := mail.Message("restore", map[string]string{"App": "x", "Link": "x", "Host": "x"}); subj != wantSubj || !regexp.MustCompile(`https://license\.example\.com/c/[A-Za-z0-9_-]{22}`).MatchString(body) {
		t.Fatalf("restore mail: %q %q", subj, body)
	}
	// The flow was created on behalf of support.
	raw, _ := sql.Open("sqlite", "file:"+db)
	defer raw.Close()
	var by int
	var state string
	if err := raw.QueryRow("SELECT by_admin, state FROM flows").Scan(&by, &state); err != nil || by != 1 || state != "email_sent" {
		t.Fatalf("flow: %d %s %v", by, state, err)
	}
	// A second support mail replaces the first link (one active restore per address).
	if code, _, errOut := runCLI([]string{"send-restore", "--email", "user@example.com", "--app", "app1"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	var armed int
	if err := raw.QueryRow("SELECT COUNT(*) FROM flows WHERE confirm_hash IS NOT NULL").Scan(&armed); err != nil || armed != 1 {
		t.Fatalf("armed links: %d %v", armed, err)
	}
	var ids, distinct int
	raw.QueryRow("SELECT COUNT(*), COUNT(DISTINCT id) FROM flows").Scan(&ids, &distinct)
	if ids != 2 || distinct != 2 {
		t.Fatalf("flows: %d %d", ids, distinct)
	}
	for name, args := range map[string][]string{
		"unknown app": {"send-restore", "--email", "user@example.com", "--app", "zzz"},
		"no license":  {"send-restore", "--email", "nobody@example.com", "--app", "app1"},
		"no email":    {"send-restore", "--app", "app1"},
	} {
		if code, _, _ := runCLI(args, "", env); code != 1 {
			t.Errorf("%s: want exit 1, got %d", name, code)
		}
	}
}

func TestMailsCarryContact(t *testing.T) {
	port, messages := fakeSMTP(t)
	db := filepath.Join(t.TempDir(), "l.db")
	env := mailEnv(db, port)
	env["LICTOR_SUPPORT_EMAIL"] = "support@example.com"
	env["LICTOR_SELLER_INFO"] = "Seller Name"
	if code, _, errOut := runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	if code, _, errOut := runCLI([]string{"send-restore", "--email", "user@example.com", "--app", "app1"}, "", env); code != 0 {
		t.Fatal(code, errOut)
	}
	msgs := messages()
	if len(msgs) != 2 {
		t.Fatalf("mails: %d", len(msgs))
	}
	for i, m := range msgs {
		subj, body := decodeMail(t, m)
		if !strings.HasSuffix(body, "\n--\nПоддержка: support@example.com\nSeller Name\n") && !strings.HasSuffix(strings.ReplaceAll(body, "\r\n", "\n"), "\n--\nПоддержка: support@example.com\nSeller Name\n") {
			t.Errorf("mail %d lacks the contact block: %q", i, body)
		}
		if strings.Contains(subj, "Seller") {
			t.Errorf("mail %d: contact in the subject", i)
		}
	}
}

func TestInvalidLegalIsAClearError(t *testing.T) {
	port, messages := fakeSMTP(t)
	db := filepath.Join(t.TempDir(), "l.db")
	env := mailEnv(db, port)
	env["LICTOR_SUPPORT_EMAIL"] = "not-an-address"
	code, _, errOut := runCLI([]string{"issue", "--email", "user@example.com", "--product", "premium"}, "", env)
	if code != 1 || !strings.Contains(errOut, "LICTOR_SUPPORT_EMAIL") || strings.Contains(errOut, "not-an-address") {
		t.Fatalf("issue: %d %q", code, errOut)
	}
	code, _, errOut = runCLI([]string{"send-restore", "--email", "user@example.com", "--app", "app1"}, "", env)
	if code != 1 || !strings.Contains(errOut, "LICTOR_SUPPORT_EMAIL") {
		t.Fatalf("send-restore: %d %q", code, errOut)
	}
	if len(messages()) != 0 {
		t.Fatal("nothing must be sent")
	}
	// The license must not be created when the mail cannot be built.
	raw, _ := sql.Open("sqlite", "file:"+db)
	defer raw.Close()
	var n int
	if err := raw.QueryRow("SELECT COUNT(*) FROM licenses").Scan(&n); err == nil && n != 0 {
		t.Fatalf("licenses: %d", n)
	}
	// With --no-mail the legal variables are not read at all.
	if code, _, errOut := runCLI([]string{"issue", "--no-mail", "--email", "user@example.com", "--product", "premium"}, "", env); code != 0 {
		t.Fatalf("--no-mail must ignore invalid legal values: %d %q", code, errOut)
	}
}

func TestNewLogger(t *testing.T) {
	var js bytes.Buffer
	newLogger("json", &js).Info("lictor started", "addr", "127.0.0.1:8080")
	var m map[string]any
	if err := json.Unmarshal(js.Bytes(), &m); err != nil || m["msg"] != "lictor started" || m["addr"] != "127.0.0.1:8080" || m["level"] != "INFO" {
		t.Fatalf("%v %q", err, js.String())
	}
	var tx bytes.Buffer
	newLogger("text", &tx).Info("lictor started", "addr", "127.0.0.1:8080")
	if !strings.Contains(tx.String(), `msg="lictor started"`) || !strings.Contains(tx.String(), "addr=127.0.0.1:8080") {
		t.Fatalf("%q", tx.String())
	}
	var def bytes.Buffer
	newLogger("", &def).Info("x")
	if !strings.Contains(def.String(), "msg=x") {
		t.Fatalf("%q", def.String())
	}
}
