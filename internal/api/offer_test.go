package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/darmoise/lictor-server/internal/config"
)

func TestOfferSuccess(t *testing.T) {
	h := newHarness(t, opts{})
	rec := h.request("GET", "/v1/offer?app_id=app1", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control %q", got)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"product_id": "premium", "price": "100.00", "currency": "RUB", "description": "Premium license"}
	if len(body) != len(want) {
		t.Fatalf("want exactly %d keys, got %v", len(want), body)
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s: got %q want %q", k, body[k], v)
		}
	}
}

func TestOfferLeaksNothing(t *testing.T) {
	h := newHarness(t, opts{})
	rec := h.request("GET", "/v1/offer?app_id=app1", nil, nil)
	for _, secret := range []string{"AA:AA", "com.example.app", "Example App", "app1", "sha256", "package"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("body leaks %q: %s", secret, rec.Body)
		}
	}
}

func TestOfferUnknownApp(t *testing.T) {
	h := newHarness(t, opts{})
	for _, path := range []string{"/v1/offer?app_id=nope", "/v1/offer?app_id=", "/v1/offer"} {
		rec := h.request("GET", path, nil, nil)
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != 400 || errCode(body) != "unknown_app" {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q", path, got)
		}
	}
}

func TestOfferRateLimit(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	for i := 0; i < limOfferIP; i++ {
		if rec := h.request("GET", "/v1/offer?app_id=app1", nil, nil); rec.Code != 200 {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	rec := h.request("GET", "/v1/offer?app_id=app1", nil, nil)
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusTooManyRequests || errCode(body) != "rate_limited" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
}

func TestOfferPerApp(t *testing.T) {
	h := newHarness(t, opts{cfgMod: func(c *config.Config) {
		c.Products["extra"] = config.Product{ID: "extra", Price: "9.99", Currency: "USD", Description: "Extra"}
		c.Apps = append(c.Apps, config.App{ID: "app2", Name: "Other App", Package: "com.example.other", Product: "extra", SHA256: c.Apps[0].SHA256})
	}})
	for path, want := range map[string][3]string{
		"/v1/offer?app_id=app1": {"premium", "100.00", "RUB"},
		"/v1/offer?app_id=app2": {"extra", "9.99", "USD"},
	} {
		code, b := h.do("GET", path, nil, nil)
		if code != 200 || b["product_id"] != want[0] || b["price"] != want[1] || b["currency"] != want[2] {
			t.Errorf("%s: %d %v", path, code, b)
		}
	}
}

func TestOfferPostRejected(t *testing.T) {
	h := newHarness(t, opts{})
	if code, _ := h.post("/v1/offer?app_id=app1", nil); code == 200 {
		t.Fatal("POST must not succeed")
	}
}
