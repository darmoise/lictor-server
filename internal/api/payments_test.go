package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/token"
)

type postRec struct {
	Body map[string]any
	Hdr  http.Header
	Auth [2]string
}

// fakeYookassa is an httptest stand-in for the YooKassa API.
type fakeYookassa struct {
	*httptest.Server
	mu       sync.Mutex
	payments map[string]map[string]any // id -> GET response
	posts    []postRec
	gets     int
	failGet  bool
}

func newFakeYookassa(t *testing.T) *fakeYookassa {
	f := &fakeYookassa{payments: map[string]map[string]any{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		u, p, _ := r.BasicAuth()
		switch {
		case r.Method == "POST" && r.URL.Path == "/v3/payments":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			json.Unmarshal(raw, &body)
			f.posts = append(f.posts, postRec{body, r.Header.Clone(), [2]string{u, p}})
			id := "pay-" + r.Header.Get("Idempotence-Key")
			meta, _ := body["metadata"].(map[string]any)
			amt, _ := body["amount"].(map[string]any)
			if _, ok := f.payments[id]; !ok {
				f.payments[id] = map[string]any{"id": id, "status": "pending", "paid": false, "amount": amt, "metadata": meta}
			}
			json.NewEncoder(w).Encode(map[string]any{"id": id, "confirmation": map[string]string{"type": "redirect", "confirmation_url": "https://pay.example.com/c/" + id}})
		case r.Method == "GET" && len(r.URL.Path) > len("/v3/payments/"):
			f.gets++
			if f.failGet {
				http.Error(w, "boom", 500)
				return
			}
			if p, ok := f.payments[r.URL.Path[len("/v3/payments/"):]]; ok {
				json.NewEncoder(w).Encode(p)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeYookassa) provider(mode string, vat int) *pay.Yookassa {
	return &pay.Yookassa{Base: f.URL, ShopID: "shop", SecretKey: "secret", ReceiptMode: mode, VatCode: vat}
}

func (f *fakeYookassa) set(id, status string, paid bool, value, cur string, meta map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.payments[id] = map[string]any{"id": id, "status": status, "paid": paid, "amount": map[string]string{"value": value, "currency": cur}, "metadata": meta}
}

func (f *fakeYookassa) setStatus(id, status string, paid bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.payments[id]["status"], f.payments[id]["paid"] = status, paid
}

func (f *fakeYookassa) postCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.posts)
}

func (f *fakeYookassa) getCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

func good(email string) map[string]string {
	return map[string]string{"lictor": "1", "product": "premium", "email": email, "app_id": "app1"}
}

func webhook(id string) map[string]any {
	return map[string]any{"type": "notification", "event": "payment.succeeded", "object": map[string]any{"id": id, "status": "succeeded"}}
}

func (h *harness) hasLicense(email string) bool {
	has, err := h.st.HasActiveLicense(context.Background(), email, "premium")
	if err != nil {
		h.t.Fatal(err)
	}
	return has
}

func TestWebhookDoubleDelivery(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	f.set("p1", "succeeded", true, "100.00", "RUB", good("User@Example.com"))
	for i := 0; i < 2; i++ {
		if c, _ := h.post("/v1/webhooks/yookassa", webhook("p1")); c != 200 {
			t.Fatalf("delivery %d: %d", i, c)
		}
	}
	h.wait()
	if !h.hasLicense("user@example.com") {
		t.Fatal("license not created")
	}
	m := h.mailer.all()
	subj, body := renderedMail(t, "purchase", map[string]string{"App": "Example App"})
	if len(m) != 1 || m[0].To != "user@example.com" || m[0].Subject != subj || m[0].Body != body {
		t.Fatalf("want exactly one purchase mail without a code, got %+v", m)
	}
}

func TestWebhookRejects(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	f.set("pending", "pending", false, "100.00", "RUB", good("a@example.com"))
	f.set("unpaid", "succeeded", false, "100.00", "RUB", good("b@example.com"))
	f.set("amount", "succeeded", true, "1.00", "RUB", good("c@example.com"))
	f.set("currency", "succeeded", true, "100.00", "USD", good("d@example.com"))
	f.set("nolictor", "succeeded", true, "100.00", "RUB", map[string]string{"product": "premium", "email": "e@example.com"})
	f.set("product", "succeeded", true, "100.00", "RUB", map[string]string{"lictor": "1", "product": "nope", "email": "f@example.com"})
	f.set("email", "succeeded", true, "100.00", "RUB", map[string]string{"lictor": "1", "product": "premium", "email": "bad"})
	for id, email := range map[string]string{"pending": "a@example.com", "unpaid": "b@example.com", "amount": "c@example.com", "currency": "d@example.com", "nolictor": "e@example.com", "product": "f@example.com"} {
		if c, _ := h.post("/v1/webhooks/yookassa", webhook(id)); c != 200 {
			t.Fatalf("%s: %d", id, c)
		}
		if h.hasLicense(email) {
			t.Errorf("%s: license must not be created", id)
		}
	}
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("email")); c != 200 {
		t.Fatal(c)
	}
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("missing")); c != 502 {
		t.Fatalf("unknown payment: %d", c)
	}
	if c, _ := h.post("/v1/webhooks/yookassa", map[string]any{"event": "payment.canceled", "object": map[string]any{"id": "pending"}}); c != 200 {
		t.Fatal(c)
	}
	h.wait()
	if len(h.mailer.all()) != 0 {
		t.Fatal("no mail expected")
	}
}

func TestWebhookProviderError(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	f.set("p1", "succeeded", true, "100.00", "RUB", good("user@example.com"))
	f.failGet = true
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("p1")); c < 500 {
		t.Fatalf("want 5xx so the provider retries, got %d", c)
	}
	f.failGet = false
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("p1")); c != 200 || !h.hasLicense("user@example.com") {
		t.Fatalf("retry must succeed: %d", c)
	}
}

// startBuy runs flow/start, the e-mail step and POST /pay; it returns flow id, verifier and the redirect target.
func (h *harness) startBuy(email string) (flowID, verifier, payURL string) {
	h.t.Helper()
	flowID, verifier = h.newFlow("buy")
	if code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {email}}, nil); code != 200 || !strings.Contains(body, `data-page="flow_confirm_email"`) {
		h.t.Fatalf("email step: %d %s", code, body)
	}
	code, _, hdr := h.form("/f/"+flowID+"/pay", nil, nil)
	if code != http.StatusSeeOther {
		h.t.Fatalf("pay: %d", code)
	}
	return flowID, verifier, hdr.Get("Location")
}

func TestBuyFlowEndToEnd(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, verifier := h.newFlow("buy")

	code, body := h.get("/f/" + flowID)
	if code != 200 || !strings.Contains(body, `data-page="flow_email" data-kind="buy"`) {
		t.Fatalf("flow page: %d %s", code, body)
	}
	code, body, _ = h.form("/f/"+flowID+"/email", url.Values{"email": {"User@Example.com"}}, nil)
	if code != 200 || !strings.Contains(body, `data-page="flow_confirm_email"`) || !strings.Contains(body, "<strong>user@example.com</strong>") {
		t.Fatalf("confirm email: %d %s", code, body)
	}
	code, _, hdr := h.form("/f/"+flowID+"/pay", nil, nil)
	if code != http.StatusSeeOther || hdr.Get("Location") != "https://pay.example.com/c/pay-"+flowID {
		t.Fatalf("pay: %d %v", code, hdr)
	}
	post := f.posts[0]
	if post.Body["capture"] != true || post.Hdr.Get("Idempotence-Key") != flowID || post.Auth != [2]string{"shop", "secret"} {
		t.Fatalf("payment request: %+v", post)
	}
	conf := post.Body["confirmation"].(map[string]any)
	if conf["type"] != "redirect" || conf["return_url"] != publicURL+"/paid/"+flowID+"/"+h.srv.paidSecret(flowID) {
		t.Fatalf("return_url: %v", conf)
	}
	meta := post.Body["metadata"].(map[string]any)
	if meta["lictor"] != "1" || meta["flow_id"] != flowID || meta["app_id"] != "app1" || meta["product"] != "premium" || meta["email"] != "user@example.com" {
		t.Fatalf("metadata %v", meta)
	}
	if amt := post.Body["amount"].(map[string]any); amt["value"] != "100.00" || amt["currency"] != "RUB" {
		t.Fatalf("amount %v", amt)
	}
	if _, has := post.Body["receipt"]; has {
		t.Fatal("receipt must be absent in mode none")
	}
	// Changing the e-mail after the payment was created keeps the old one; a second /pay creates no second payment.
	code, body, _ = h.form("/f/"+flowID+"/email", url.Values{"email": {"other@example.com"}}, nil)
	if code != 200 || !strings.Contains(body, `data-page="flow_confirm_email"`) || !strings.Contains(body, "user@example.com") || strings.Contains(body, "other@example.com") {
		t.Fatalf("email after payment: %d %s", code, body)
	}
	if code, _, hdr = h.form("/f/"+flowID+"/pay", nil, nil); code != http.StatusSeeOther || hdr.Get("Location") != "https://pay.example.com/c/pay-"+flowID {
		t.Fatalf("second pay: %d %v", code, hdr)
	}
	if f.postCount() != 1 {
		t.Fatalf("payments created: %d", f.postCount())
	}
	if code, body := h.get("/f/" + flowID); code != 200 || !strings.Contains(body, `data-page="flow_confirm_email"`) {
		t.Fatalf("flow page after payment: %d", code)
	}

	d := dev(1)
	if c, b := h.claim(verifier, d); c != 200 || b["status"] != "pending" {
		t.Fatalf("claim before payment: %d %v", c, b)
	}
	f.setStatus("pay-"+flowID, "succeeded", true)
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("pay-"+flowID)); c != 200 {
		t.Fatal(c)
	}
	mail := h.lastMail()
	_, wantBody := renderedMail(t, "purchase", map[string]string{"App": "Example App", "Code": codeRe.FindString(mail.Body)})
	if mail.To != "user@example.com" || codeRe.FindString(mail.Body) == "" || mail.Body != wantBody {
		t.Fatalf("purchase mail: %+v", mail)
	}
	c, b := h.claim(verifier, d)
	if c != 200 || b["status"] != "ok" || b["email_masked"] != "u***@example.com" {
		t.Fatalf("claim: %d %v", c, b)
	}
	p, err := token.Verify(h.pub, b["token"].(string))
	if err != nil || token.Validate(p, "premium", d.b64(), h.now) != nil || b["kid"] != token.KID(h.pub) {
		t.Fatalf("offline verification failed: %v", err)
	}
	if lic := b["license"].(map[string]any); lic["id"] != p.LID || lic["devices_used"].(float64) != 1 {
		t.Fatalf("license: %v", lic)
	}
	h.now = h.now.Add(24 * time.Hour)
	c, b = h.refresh(b["token"].(string), d)
	if c != 200 {
		t.Fatal(c, b)
	}
	if np, err := token.Verify(h.pub, b["token"].(string)); err != nil || np.EXP <= p.EXP {
		t.Fatalf("refreshed token must extend exp: %v", err)
	}
}

func TestBuyPaymentReceiptAndProviderError(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("basic", 4)})
	h.startBuy("user@example.com")
	r := f.posts[0].Body["receipt"].(map[string]any)
	item := r["items"].([]any)[0].(map[string]any)
	if item["vat_code"].(float64) != 4 || r["customer"].(map[string]any)["email"] != "user@example.com" {
		t.Fatalf("receipt %v", r)
	}

	f2 := newFakeYookassa(t)
	prov := f2.provider("none", 0)
	f2.Close() // provider unreachable
	h2 := newHarness(t, opts{pay: prov})
	flowID, _ := h2.newFlow("buy")
	h2.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil)
	if code, body, _ := h2.form("/f/"+flowID+"/pay", nil, nil); code != 502 || !strings.Contains(body, `data-msg="pay_create_failed"`) {
		t.Fatalf("%d %s", code, body)
	}
}

func TestPaidPageFallback(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, _, _ := h.startBuy("user@example.com")
	path := "/paid/" + flowID + "/" + h.srv.paidSecret(flowID)

	code, body := h.get(path)
	if code != 200 || !strings.Contains(body, `data-payment-state="pending"`) || !strings.Contains(body, `http-equiv="refresh" content="3"`) {
		t.Fatalf("pending page: %d %s", code, body)
	}
	if f.getCount() != 1 {
		t.Fatalf("first view must poll once, got %d", f.getCount())
	}
	h.get(path)
	if f.getCount() != 1 {
		t.Fatalf("a second view within 3 s must not call the provider, got %d", f.getCount())
	}
	// The webhook never arrives, but the payment succeeded.
	f.setStatus("pay-"+flowID, "succeeded", true)
	h.now = h.now.Add(4 * time.Second)
	code, body = h.get(path)
	if code != 200 || !strings.Contains(body, `data-payment-state="confirmed"`) || codeRe.FindString(body) == "" || !strings.Contains(body, "u***@example.com") {
		t.Fatalf("confirmed page: %d %s", code, body)
	}
	if h.lastMail().To != "user@example.com" {
		t.Fatal("purchase mail to the buyer expected")
	}

	// Canceled payment.
	f2 := newFakeYookassa(t)
	h2 := newHarness(t, opts{pay: f2.provider("none", 0)})
	id2, _, _ := h2.startBuy("user@example.com")
	f2.setStatus("pay-"+id2, "canceled", false)
	h2.now = h2.now.Add(4 * time.Second)
	code, body = h2.get("/paid/" + id2 + "/" + h2.srv.paidSecret(id2))
	if code != 200 || !strings.Contains(body, `data-payment-state="failed"`) {
		t.Fatalf("failed page: %d %s", code, body)
	}
	// Wrong secret.
	if code, _ := h.get("/paid/" + flowID + "/" + strings.Repeat("A", 43)); code != 404 {
		t.Fatalf("wrong secret: %d", code)
	}
}

func TestWebhookLostFlow(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, verifier, _ := h.startBuy("user@example.com")
	h.now = h.now.Add(25 * time.Hour) // the flow expired before the webhook arrived
	f.setStatus("pay-"+flowID, "succeeded", true)
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("pay-"+flowID)); c != 200 {
		t.Fatal(c)
	}
	if !h.hasLicense("user@example.com") {
		t.Fatal("money was taken: the license must exist")
	}
	m := h.lastMail()
	_, wantBody := renderedMail(t, "purchase", map[string]string{"App": "Example App"})
	if m.Body != wantBody || codeRe.FindString(m.Body) != "" {
		t.Fatalf("mail without a code expected: %q", m.Body)
	}
	fl, err := h.st.FlowByID(context.Background(), flowID)
	if err != nil || fl.State == "confirmed" || fl.Code != "" {
		t.Fatalf("expired flow must not be confirmed: %+v %v", fl, err)
	}
	if c, b := h.claim(verifier, dev(1)); c != 200 || b["status"] != "expired" {
		t.Fatalf("%d %v", c, b)
	}
}

func TestDoublePurchase(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0), rateMult: 1})
	h.addLicense("user@example.com", 3)
	flowID, _ := h.newFlow("buy")
	code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {"User@example.com"}}, nil)
	if code != 200 || !strings.Contains(body, `data-page="flow_exists"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, _ := h.form("/f/"+flowID+"/pay", nil, nil); code != 303 || f.postCount() != 0 {
		t.Fatalf("no payment may be created for an existing license: %d %d", code, f.postCount())
	}
	for i := 0; i < 4; i++ {
		h.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil)
	}
	code, body, _ = h.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil)
	if !strings.Contains(body, `data-msg="email_toomany"`) {
		t.Fatalf("6th attempt on one flow must be limited: %d %s", code, body)
	}
}

func TestPriceMismatchIsLoggedAsError(t *testing.T) {
	f := newFakeYookassa(t)
	var logs bytes.Buffer
	h := newHarness(t, opts{pay: f.provider("none", 0), logOut: &logs})
	f.set("old-price", "succeeded", true, "90.00", "RUB", good("user@example.com"))
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("old-price")); c != 200 {
		t.Fatal(c)
	}
	out := logs.String()
	if h.hasLicense("user@example.com") || !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "does not match the configured price") || !strings.Contains(out, "old-price") {
		t.Fatalf("log: %s", out)
	}
}

func TestWebhookRateLimit(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0), rateMult: 1})
	f.set("p1", "succeeded", true, "100.00", "RUB", good("user@example.com"))
	for i := 0; i < limWebhookIP; i++ {
		if c, _ := h.post("/v1/webhooks/yookassa", webhook("p1")); c != 200 {
			t.Fatalf("webhook %d: %d", i, c)
		}
	}
	gets := f.getCount()
	if c, b := h.post("/v1/webhooks/yookassa", webhook("p1")); c != 429 || errCode(b) != "rate_limited" {
		t.Fatalf("over the limit: %d %v", c, b)
	}
	if f.getCount() != gets {
		t.Fatal("a limited webhook must not cause an outgoing request")
	}
}

type panicMailer struct{}

func (panicMailer) Send(context.Context, string, string, string) error { panic("boom") }

func TestBackgroundPanicIsContained(t *testing.T) {
	h := newHarness(t, opts{})
	h.srv.Mailer = panicMailer{}
	h.addLicense("user@example.com", 3)
	h.form("/f/"+func() string { id, _ := h.newFlow("restore"); return id }()+"/email", url.Values{"email": {"user@example.com"}}, nil)
	h.wait() // returns: the WaitGroup was released although the job panicked
}
