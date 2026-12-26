package api

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/config"
)

// twoApps adds a second app with its own product.
func twoApps(c *config.Config) {
	c.Products["app2-full"] = config.Product{ID: "app2-full", Price: "100.00", Currency: "RUB", Description: "Second license"}
	c.Apps = append(c.Apps, config.App{ID: "app2", Name: "Second App", Package: "com.example.app2", Product: "app2-full",
		SHA256: []string{strings.TrimSuffix(strings.Repeat("BB:", 32), ":")}})
}

func TestOpenLinkPerApp(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0), cfgMod: twoApps})
	for _, app := range []string{"app1", "app2"} {
		want := publicURL + "/open/" + app
		// flow_state "processed": a buy flow with an e-mail posted again after it was confirmed.
		h.now = h.now.Add(21 * time.Minute)
		fid, _ := h.newFlowFor(app, "restore")
		h.addLicenseFor("user@example.com", app)
		_, _, link := h.restoreLinkFor(fid, "user@example.com")
		if code, body, _ := h.form(link+"/confirm", nil, nil); code != 200 || !strings.Contains(body, `data-page="confirm_done"`) {
			t.Fatalf("confirm: %d %s", code, body)
		}
		_, body := h.get(link)
		if !strings.Contains(body, `href="`+want+`"`) || strings.Contains(body, `/open"`) {
			t.Errorf("%s confirm_done: %s", app, body)
		}
		// the restore flow is confirmed: its /f page says "open"
		_, body = h.get("/f/" + fid)
		if !strings.Contains(body, `data-msg="open"`) || !strings.Contains(body, `href="`+want+`"`) || strings.Contains(body, `/open"`) {
			t.Errorf("%s flow_state open: %s", app, body)
		}
		// posting the e-mail form to a processed flow shows "processed"
		code, body, _ := h.form("/f/"+fid+"/email", url.Values{"email": {"user@example.com"}}, nil)
		if code != 200 || !strings.Contains(body, `data-msg="processed"`) || !strings.Contains(body, `href="`+want+`"`) {
			t.Errorf("%s processed: %d %s", app, code, body)
		}
		// paid page of a bought flow
		h.now = h.now.Add(1)
		pid, _ := h.newFlowFor(app, "buy")
		h.form("/f/"+pid+"/email", url.Values{"email": {app + "@example.com"}}, nil)
		h.form("/f/"+pid+"/pay", nil, nil)
		f.set("pay-"+pid, "succeeded", true, "100.00", "RUB", map[string]string{"lictor": "1", "flow_id": pid, "app_id": app,
			"product": h.cfg.Apps[map[string]int{"app1": 0, "app2": 1}[app]].Product, "email": app + "@example.com"})
		if c, _ := h.post("/v1/webhooks/yookassa", webhook("pay-"+pid)); c != 200 {
			t.Fatal(c)
		}
		_, body = h.get("/paid/" + pid + "/" + h.srv.paidSecret(pid))
		if !strings.Contains(body, `data-payment-state="confirmed"`) || !strings.Contains(body, `href="`+want+`"`) || strings.Contains(body, `/open"`) {
			t.Errorf("%s paid: %s", app, body)
		}
	}
}

func TestOpenRoutes(t *testing.T) {
	h := newHarness(t, opts{cfgMod: twoApps})
	csp := "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'"
	for path, want := range map[string]int{"/open": 200, "/open/app1": 200, "/open/app2": 200, "/open/unknown": 404, "/open/APP1": 404, "/open/": 404, "/open/app1/x": 404} {
		rec := h.request("GET", path, nil, nil)
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s: content type %q", path, ct)
		}
		if rec.Header().Get("Content-Security-Policy") != csp || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Location") != "" {
			t.Errorf("%s: headers %v", path, rec.Header())
		}
		body := rec.Body.String()
		if want == 200 && !strings.Contains(body, `data-page="open"`) {
			t.Errorf("%s: %s", path, body)
		}
		if want == 404 && !strings.Contains(body, `data-page="notfound"`) {
			t.Errorf("%s: %s", path, body)
		}
	}
	rec := h.request("GET", "/.well-known/assetlinks.json", nil, nil)
	for _, want := range []string{"com.example.app", "com.example.app2", strings.TrimSuffix(strings.Repeat("BB:", 32), ":")} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("assetlinks lacks %q", want)
		}
	}
	if rec := h.request("POST", "/open/app1", nil, nil); rec.Code == 200 {
		t.Error("POST must not be served")
	}
}
