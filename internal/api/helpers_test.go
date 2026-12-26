package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/migrate"
	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

const publicURL = "https://license.example.com"

type sentMail struct{ To, Subject, Body string }

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

func (f *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentMail{to, subject, body})
	return nil
}

func (f *fakeMailer) all() []sentMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentMail(nil), f.sent...)
}

// testDevice is a deterministic device key: P-256 (65-byte point) or Ed25519 (32 bytes).
type testDevice struct {
	pub  []byte
	sign func(msg []byte) []byte
}

func dev(n byte) testDevice {
	d := make([]byte, 32)
	d[31], d[0] = n, 1
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		panic(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return testDevice{pub, func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
		if err != nil {
			panic(err)
		}
		return sig
	}}
}

func edDev(n byte) testDevice {
	seed := make([]byte, 32)
	seed[0] = n
	priv := ed25519.NewKeyFromSeed(seed)
	return testDevice{priv.Public().(ed25519.PublicKey), func(msg []byte) []byte { return ed25519.Sign(priv, msg) }}
}

func (d testDevice) b64() string { return token.B64(d.pub) }

// proof signs the reclaim message for tok and ts.
func (d testDevice) proof(tok string, ts int64) string {
	return token.B64(d.sign(token.ReclaimMessage(tok, ts)))
}

type harness struct {
	t      *testing.T
	srv    *Server
	h      http.Handler
	st     *store.Store
	mailer *fakeMailer
	cfg    *config.Config
	now    time.Time
	pub    ed25519.PublicKey
	seq    int
}

type opts struct {
	rateMult int
	pay      pay.PaymentProvider
	imp      migrate.ImportProvider
	trusted  bool
	cfgMod   func(*config.Config)
	genCode  func() (string, error)
	logOut   io.Writer
}

func newHarness(t *testing.T, o opts) *harness {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	cfg := &config.Config{
		SigningKey: priv, CodeHMACKey: []byte("test-hmac-key-0123456789"),
		Products: map[string]config.Product{
			"premium": {ID: "premium", Price: "100.00", Currency: "RUB", Description: "Premium license"},
		},
		PublicURL: publicURL, TZ: time.UTC,
		Apps: []config.App{{ID: "app1", Name: "Example App", Package: "com.example.app", Product: "premium",
			SHA256: []string{strings.TrimSuffix(strings.Repeat("AA:", 32), ":")}}},
		TokenTTL: 30 * 24 * time.Hour, RateMult: o.rateMult, TrustedProxy: o.trusted,
		RuStore: config.RuStore{ProductMap: map[string]string{"premium_item": "premium"}},
	}
	if cfg.RateMult == 0 {
		cfg.RateMult = 100
	}
	if o.cfgMod != nil {
		o.cfgMod(cfg)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var logw io.Writer = io.Discard
	if o.logOut != nil {
		logw = o.logOut
	}
	h := &harness{t: t, st: st, mailer: &fakeMailer{}, cfg: cfg, now: time.Unix(1700000000, 0), pub: priv.Public().(ed25519.PublicKey)}
	h.srv = New(Deps{Cfg: cfg, Store: st, Mailer: h.mailer, Pay: o.pay, Import: o.imp, GenCode: o.genCode,
		Now: func() time.Time { return h.now }, Log: slog.New(slog.NewTextHandler(logw, nil))})
	h.h = h.srv.Handler()
	return h
}

func (h *harness) wait() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.srv.Wait(ctx)
}

func (h *harness) request(method, path string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = "192.0.2.10:1234"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec
}

func (h *harness) do(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	rec := h.request(method, path, rd, hdr)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (h *harness) post(path string, body any) (int, map[string]any) {
	return h.do("POST", path, body, nil)
}

// get fetches a web page and returns status and body.
func (h *harness) get(path string) (int, string) {
	rec := h.request("GET", path, nil, nil)
	return rec.Code, rec.Body.String()
}

// form posts a web form (no extra headers: Origin and Sec-Fetch-Site are absent).
func (h *harness) form(path string, v url.Values, hdr map[string]string) (int, string, http.Header) {
	if hdr == nil {
		hdr = map[string]string{}
	}
	hdr["Content-Type"] = "application/x-www-form-urlencoded"
	rec := h.request("POST", path, strings.NewReader(v.Encode()), hdr)
	return rec.Code, rec.Body.String(), rec.Header()
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (h *harness) addLicense(email string, limit int) string {
	h.t.Helper()
	id := store.NewID()
	ok, err := h.st.InsertLicense(context.Background(), store.License{ID: id, Email: email, Product: "premium", DeviceLimit: limit,
		Source: "manual", SourceRef: store.NewID(), CreatedAt: h.now.Unix()})
	if err != nil || !ok {
		h.t.Fatal(ok, err)
	}
	return id
}

// newFlow calls /v1/flow/start and returns the flow id and the verifier.
func (h *harness) newFlow(kind string) (flowID, verifier string) {
	h.t.Helper()
	return h.newFlowFor("app1", kind)
}

// newFlowFor is newFlow for the given app id.
func (h *harness) newFlowFor(appID, kind string) (flowID, verifier string) {
	h.t.Helper()
	h.seq++
	v := sha256.Sum256([]byte{byte(h.seq), byte(h.seq >> 8), 'v'})
	verifier = token.B64(v[:])
	ch := sha256.Sum256(v[:])
	code, body := h.post("/v1/flow/start", map[string]string{"app_id": appID, "kind": kind, "challenge": token.B64(ch[:]), "device_label": "Pixel 7"})
	if code != 201 {
		h.t.Fatalf("flow/start: %d %v", code, body)
	}
	return body["flow_id"].(string), verifier
}

func (h *harness) claim(verifier string, d testDevice) (int, map[string]any) {
	return h.post("/v1/flow/claim", map[string]string{"verifier": verifier, "device_pubkey": d.b64()})
}

var (
	linkRe = regexp.MustCompile(`https://license\.example\.com/c/[A-Za-z0-9_-]+`)
	codeRe = regexp.MustCompile(`\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b`)
)

func (h *harness) lastMail() sentMail {
	h.wait()
	m := h.mailer.all()
	if len(m) == 0 {
		h.t.Fatal("no mail sent")
	}
	return m[len(m)-1]
}

// restoreLink starts a restore flow for email and returns flow id, verifier and the path of the link in the mail.
func (h *harness) restoreLink(email string) (flowID, verifier, link string) {
	h.t.Helper()
	flowID, verifier = h.newFlow("restore")
	before := len(h.mailer.all())
	if code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {email}}, nil); code != 200 || !strings.Contains(body, `data-page="flow_sent"`) {
		h.t.Fatalf("restore email: %d %s", code, body)
	}
	h.wait()
	if len(h.mailer.all()) == before {
		return flowID, verifier, ""
	}
	return flowID, verifier, strings.TrimPrefix(linkRe.FindString(h.lastMail().Body), publicURL)
}

// activate runs the whole restore flow (email, link, confirm, claim) for email and device d.
func (h *harness) activate(email string, d testDevice) (int, map[string]any) {
	h.t.Helper()
	h.now = h.now.Add(21 * time.Minute) // restore mails are limited to 3 per hour per address
	_, verifier, link := h.restoreLink(email)
	if link == "" {
		h.t.Fatal("no restore mail")
	}
	if code, body, _ := h.form(link+"/confirm", nil, nil); code != 200 || !strings.Contains(body, `data-page="confirm_done"`) {
		h.t.Fatalf("confirm: %d %s", code, body)
	}
	return h.claim(verifier, d)
}

func (h *harness) activateByCode(code string, d testDevice) (int, map[string]any) {
	return h.post("/v1/activate_code", map[string]string{"code": code, "device_pubkey": d.b64()})
}

// tokenFor signs a token for a device the way the server does.
func (h *harness) tokenFor(lid string, d testDevice) string {
	tok, err := token.Sign(h.cfg.SigningKey, token.Payload{V: 1, LID: lid, Product: "premium", Dev: d.b64(),
		IAT: h.now.Unix(), EXP: h.now.Add(h.cfg.TokenTTL).Unix()})
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) refresh(tok string, d testDevice) (int, map[string]any) {
	return h.post("/v1/refresh", map[string]string{"token": tok, "device_pubkey": d.b64()})
}

// renderedMail returns what the server must send for the named template.
func renderedMail(t *testing.T, name string, data map[string]string) (subject, body string) {
	t.Helper()
	subject, body, err := mail.Message(name, data)
	if err != nil {
		t.Fatal(err)
	}
	return
}

// addLicenseFor adds a license of the product of the given app.
func (h *harness) addLicenseFor(email, appID string) string {
	h.t.Helper()
	app, _ := h.cfg.AppByID(appID)
	id := store.NewID()
	ok, err := h.st.InsertLicense(context.Background(), store.License{ID: id, Email: email, Product: app.Product, DeviceLimit: 3,
		Source: "manual", SourceRef: store.NewID(), CreatedAt: h.now.Unix()})
	if err != nil || !ok {
		h.t.Fatal(ok, err)
	}
	return id
}

// restoreLinkFor posts the e-mail of an already started restore flow and returns the link of the mail.
func (h *harness) restoreLinkFor(flowID, email string) (string, string, string) {
	h.t.Helper()
	before := len(h.mailer.all())
	if code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {email}}, nil); code != 200 || !strings.Contains(body, `data-page="flow_sent"`) {
		h.t.Fatalf("restore email: %d %s", code, body)
	}
	h.wait()
	if len(h.mailer.all()) == before {
		h.t.Fatal("no restore mail")
	}
	return flowID, "", strings.TrimPrefix(linkRe.FindString(h.lastMail().Body), publicURL)
}
