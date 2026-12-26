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
		"null origin":     {"Origin": "null"},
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
		if code, _, _ := h.form(link+action, nil, map[string]string{"Origin": "https://evil.example.com"}); code != 403 {
			t.Errorf("%s: %d", action, code)
		}
	}
	if code, body := h.get(link); code != 200 || !strings.Contains(body, `data-action="confirm"`) {
		t.Fatalf("the link must still be pending: %d", code)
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
