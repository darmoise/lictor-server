package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newReq(hdr map[string]string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.10:1234"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestCSRF(t *testing.T) {
	h := newHarness(t, opts{})
	flowID, _ := h.newFlow("restore")
	h.addLicense("user@example.com", 3)
	form := url.Values{"email": {"user@example.com"}}
	state := func() string {
		f, _ := h.st.FlowByID(context.Background(), flowID)
		return f.State
	}
	for name, hdr := range map[string]map[string]string{
		"foreign origin":  {"Origin": "https://evil.example.com"},
		"scheme mismatch": {"Origin": "http://license.example.com"},
		"cross-site":      {"Sec-Fetch-Site": "cross-site"},
		"same-site":       {"Sec-Fetch-Site": "same-site"},
	} {
		code, _, _ := h.form("/f/"+flowID+"/email", form, hdr)
		if code != 403 || state() != "created" {
			t.Errorf("%s: want 403 and no change, got %d (state %s)", name, code, state())
		}
	}
	for name, hdr := range map[string]map[string]string{
		"upper-case host, default port": {"Origin": "https://LICENSE.Example.com:443"},
		"no headers":                    nil,
		"right origin":                  {"Origin": publicURL, "Sec-Fetch-Site": "same-origin"},
		"user-initiated":                {"Sec-Fetch-Site": "none"},
		"null origin, same-origin":      {"Origin": "null", "Sec-Fetch-Site": "same-origin"},
	} {
		h2 := newHarness(t, opts{})
		id, _ := h2.newFlow("restore")
		if code, _, _ := h2.form("/f/"+id+"/email", form, hdr); code != 200 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// The same protects the confirm and deny buttons.
	h.now = h.now.Add(1)
	_, _, link := h.restoreLink("user@example.com")
	for _, action := range []string{"/confirm", "/deny"} {
		for name, hdr := range map[string]map[string]string{
			"foreign origin":   {"Origin": "https://evil.example.com"},
			"null, cross-site": {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		} {
			if code, body, _ := h.form(link+action, nil, hdr); code != 403 || !strings.Contains(body, `data-msg="forbidden"`) {
				t.Errorf("%s %s: %d", action, name, code)
			}
		}
	}
	if code, body := h.get(link); code != 200 || !strings.Contains(body, `data-action="confirm"`) {
		t.Fatalf("the link must still be pending: %d", code)
	}
	// Same-origin with Origin: null (no-referrer pages) is accepted.
	if code, body, _ := h.form(link+"/confirm", nil, map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}); code != 200 || !strings.Contains(body, `data-page="confirm_done"`) {
		t.Fatalf("confirm with null origin: %d %s", code, body)
	}
	// Deny uses its own harness and link: the first link is already confirmed.
	h2 := newHarness(t, opts{})
	h2.addLicense("user@example.com", 3)
	_, _, link2 := h2.restoreLink("user@example.com")
	if code, body, _ := h2.form(link2+"/deny", nil, map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}); code != 200 || !strings.Contains(body, `data-page="denied"`) {
		t.Fatalf("deny with null origin: %d %s", code, body)
	}
}

func TestCSRFMatrix(t *testing.T) {
	cases := []struct {
		name, sfs, origin string
		want              int
	}{
		{"same-origin, null origin (regression)", "same-origin", "null", 200},
		{"same-origin, no origin", "same-origin", "", 200},
		{"same-origin, own origin", "same-origin", publicURL, 200},
		{"same-origin, foreign origin", "same-origin", "https://evil.example.com", 403},
		{"none, null origin", "none", "null", 200},
		{"none, no origin", "none", "", 200},
		{"none, foreign origin", "none", "https://evil.example.com", 403},
		{"cross-site, null origin", "cross-site", "null", 403},
		{"cross-site, own origin", "cross-site", publicURL, 403},
		{"cross-site, no origin", "cross-site", "", 403},
		{"same-site, no origin", "same-site", "", 403},
		{"same-site, sibling subdomain", "same-site", "https://sub.example.com", 403},
		{"bogus fetch site", "bogus", "", 403},
		{"no fetch site, null origin", "", "null", 200},
		{"no headers", "", "", 200},
		{"no fetch site, foreign origin", "", "https://evil.example.org", 403},
		{"no fetch site, http scheme", "", "http://license.example.com", 403},
		{"no fetch site, other port", "", "https://license.example.com:8443", 403},
		// Normalization of the origin is pinned here, it is not a requirement.
		{"no fetch site, trailing slash", "", "https://license.example.com/", 200},
		{"no fetch site, upper case, default port", "", "https://LICENSE.Example.com:443", 200},
		{"mixed-case fetch site", "Same-Origin", "", 200},
		{"no fetch site, NULL origin", "", "NULL", 403},
	}
	form := url.Values{"email": {"user@example.com"}}
	for _, c := range cases {
		h := newHarness(t, opts{})
		id, _ := h.newFlow("restore")
		hdr := map[string]string{}
		if c.sfs != "" {
			hdr["Sec-Fetch-Site"] = c.sfs
		}
		if c.origin != "" {
			hdr["Origin"] = c.origin
		}
		code, body, _ := h.form("/f/"+id+"/email", form, hdr)
		f, _ := h.st.FlowByID(context.Background(), id)
		if code != c.want {
			t.Errorf("%s: want %d, got %d", c.name, c.want, code)
		}
		if c.want == 403 && (!strings.Contains(body, `data-msg="forbidden"`) || f.State != "created") {
			t.Errorf("%s: want forbidden page and state created, got state %s", c.name, f.State)
		}
		if c.want == 200 && f.State != "email_sent" {
			t.Errorf("%s: want state email_sent, got %s", c.name, f.State)
		}
	}
}

// TestCSRFBuyAndPay covers the buy flow, whose pages also run under no-referrer.
func TestCSRFBuyAndPay(t *testing.T) {
	null := map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}
	h := newHarness(t, opts{})
	id, _ := h.newFlow("buy")
	form := url.Values{"email": {"user@example.com"}}
	code, body, _ := h.form("/f/"+id+"/email", form, null)
	f, _ := h.st.FlowByID(context.Background(), id)
	if code != 200 || !strings.Contains(body, `data-page="flow_confirm_email"`) || f.State != "email_sent" {
		t.Fatalf("buy email with null origin: %d (state %s)", code, f.State)
	}

	// Without a payment provider a fresh flow (state created) is sent back to
	// the flow page before the provider is called.
	h2 := newHarness(t, opts{})
	id2, _ := h2.newFlow("buy")
	code, body, _ = h2.form("/f/"+id2+"/pay", nil, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "null"})
	if code != 403 || !strings.Contains(body, `data-msg="forbidden"`) {
		t.Fatalf("pay cross-site: %d", code)
	}
	code, _, hdr := h2.form("/f/"+id2+"/pay", nil, null)
	if code != http.StatusSeeOther || hdr.Get("Location") != "/f/"+id2 {
		t.Fatalf("pay same-origin, null origin: %d %q", code, hdr.Get("Location"))
	}

	// With a provider the same request leads to the payment page.
	fy := newFakeYookassa(t)
	h3 := newHarness(t, opts{pay: fy.provider("none", 0)})
	id3, _ := h3.newFlow("buy")
	if c, b, _ := h3.form("/f/"+id3+"/email", form, null); c != 200 || !strings.Contains(b, `data-page="flow_confirm_email"`) {
		t.Fatalf("email step: %d", c)
	}
	code, _, hdr = h3.form("/f/"+id3+"/pay", nil, null)
	if code != http.StatusSeeOther || hdr.Get("Location") == "" || hdr.Get("Location") == "/f/"+id3 {
		t.Fatalf("pay redirect: %d %q", code, hdr.Get("Location"))
	}
}

func TestWebHeaders(t *testing.T) {
	h := newHarness(t, opts{})
	flowID, _ := h.newFlow("buy")
	for _, p := range []string{"/f/" + flowID, "/open", "/open/app1", "/open/unknown", "/open/", "/f/" + strings.Repeat("x", 22), "/nonexistent"} {
		rec := h.request("GET", p, nil, nil)
		hd := rec.Header()
		if hd.Get("Cache-Control") != "no-store" || hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", p, hd)
		}
		csp := hd.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "form-action") || strings.Contains(csp, "script") {
			t.Errorf("%s: CSP %q", p, csp)
		}
	}
	css := h.request("GET", "/static/style.css", nil, nil)
	if css.Code != 200 || css.Header().Get("Cache-Control") != "public, max-age=3600" || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("css: %d %v", css.Code, css.Header())
	}
	al := h.request("GET", "/.well-known/assetlinks.json", nil, nil)
	if al.Code != 200 || al.Header().Get("Content-Type") != "application/json" || al.Header().Get("Cache-Control") == "no-store" {
		t.Fatalf("assetlinks: %d %v", al.Code, al.Header())
	}
	body := al.Body.String()
	if !strings.Contains(body, `"package_name":"com.example.app"`) || !strings.Contains(body, strings.TrimSuffix(strings.Repeat("AA:", 32), ":")) ||
		!strings.Contains(body, "delegate_permission/common.handle_all_urls") {
		t.Fatalf("assetlinks body: %s", body)
	}
	if strings.Contains(body, "<html") {
		t.Fatal("assetlinks must be JSON")
	}
}

func TestPageParameterValidation(t *testing.T) {
	h := newHarness(t, opts{})
	for _, p := range []string{"/f/short", "/f/" + strings.Repeat("a", 70), "/c/bad!token", "/paid/x/y"} {
		if code, _ := h.get(p); code != 404 {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, _ := h.get("/f/" + strings.Repeat("A", 22)); code != 404 {
		t.Error("unknown flow must be 404")
	}
}
