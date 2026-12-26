package api

import (
	"strings"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/config"
)

func withLegal(c *config.Config) {
	c.Legal = config.Legal{
		Links:        []config.LegalLink{{Name: "Terms", URL: "https://example.com/terms"}, {Name: "Privacy", URL: "https://example.com/privacy"}},
		SellerInfo:   "Seller Name",
		SupportEmail: "support@example.com",
	}
}

func TestNoFooterWithoutLegal(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, _, _ := h.startBuy("user@example.com")
	for _, p := range []string{"/paid/" + flowID + "/" + h.srv.paidSecret(flowID), "/f/" + flowID, "/open", "/nonexistent"} {
		if _, body := h.get(p); strings.Contains(body, "<footer") {
			t.Errorf("%s: unexpected footer", p)
		}
	}
	h.wait()
	for _, m := range h.mailer.all() {
		if strings.Contains(m.Body, "--\n") || strings.Contains(m.Body, "Поддержка") {
			t.Errorf("unexpected contact block: %q", m.Body)
		}
	}
}

func TestFooterOnPages(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0), cfgMod: withLegal})
	flowID, _, _ := h.startBuy("user@example.com")
	paid := "/paid/" + flowID + "/" + h.srv.paidSecret(flowID)
	for _, p := range []string{paid, "/f/" + flowID, "/open", "/nonexistent"} {
		rec := h.request("GET", p, nil, nil)
		body := rec.Body.String()
		for _, want := range []string{`<footer data-footer>`, `href="https://example.com/terms"`, `>Privacy</a>`, `rel="noopener noreferrer"`,
			`href="mailto:support@example.com"`, "Продавец: Seller Name"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: lacks %q", p, want)
			}
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'" {
			t.Errorf("%s: CSP changed: %q", p, csp)
		}
	}
	// A confirmed payment page carries the footer too.
	f.setStatus("pay-"+flowID, "succeeded", true)
	h.now = h.now.Add(4 * time.Second)
	if _, body := h.get(paid); !strings.Contains(body, `data-payment-state="confirmed"`) || !strings.Contains(body, "<footer") {
		t.Fatalf("confirmed page: %s", body)
	}
}

func TestPurchaseMailHasContact(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0), cfgMod: withLegal})
	f.set("p1", "succeeded", true, "100.00", "RUB", good("user@example.com"))
	if c, _ := h.post("/v1/webhooks/yookassa", webhook("p1")); c != 200 {
		t.Fatal(c)
	}
	m := h.lastMail()
	if !strings.HasSuffix(m.Body, "\n--\nПоддержка: support@example.com\nSeller Name\n") || strings.Contains(m.Subject, "Seller") || strings.Contains(m.Subject, "support@") {
		t.Fatalf("%+v", m)
	}
	plain, _ := renderedMail(t, "purchase", map[string]string{"App": "Example App"})
	if m.Subject != plain {
		t.Fatalf("subject changed: %q", m.Subject)
	}
}
