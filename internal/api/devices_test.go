package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/token"
)

func TestDevicesLimitAndEviction(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 2)
	email := "user@example.com"
	c, b := h.activate(email, dev(1))
	if c != 200 || b["replaced_device"] != false {
		t.Fatalf("%d %v", c, b)
	}
	h.now = h.now.Add(time.Minute)
	h.activate(email, dev(2))
	h.now = h.now.Add(time.Minute)
	// The same key again: no new row, no eviction.
	c, b = h.activate(email, dev(2))
	lic := b["license"].(map[string]any)
	if c != 200 || b["replaced_device"] != false || lic["devices_used"].(float64) != 2 {
		t.Fatalf("%d %v", c, b)
	}
	lid := lic["id"].(string)
	if _, total, _ := h.st.CountDevices(context.Background(), lid); total != 2 {
		t.Fatalf("rows: %d", total)
	}
	// Device 1 has the oldest last_seen_at, so device 3 evicts it.
	h.now = h.now.Add(time.Minute)
	c, b = h.activate(email, dev(3))
	if c != 200 || b["replaced_device"] != true {
		t.Fatalf("%d %v", c, b)
	}
	c, b = h.refresh(h.tokenFor(lid, dev(1)), dev(1))
	if c != 403 || errCode(b) != "device_revoked" || b["reclaimable"] != true {
		t.Fatalf("evicted device refresh: %d %v", c, b)
	}
	if c, _ := h.refresh(h.tokenFor(lid, dev(2)), dev(2)); c != 200 {
		t.Fatalf("device 2 refresh: %d", c)
	}
	// The evicted device activates again: revoked_at is reset, it counts toward the limit and evicts another.
	h.now = h.now.Add(time.Minute)
	c, b = h.activate(email, dev(1))
	if c != 200 || b["replaced_device"] != true {
		t.Fatalf("%d %v", c, b)
	}
	active, total, _ := h.st.CountDevices(context.Background(), lid)
	if active != 2 || total != 3 {
		t.Fatalf("active=%d total=%d", active, total)
	}
}

func TestEvictionLimit(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 1)
	email := "user@example.com"
	h.activate(email, dev(1))
	for i := 0; i < 5; i++ { // five evictions are allowed
		d := dev(3)
		if i%2 == 1 {
			d = dev(2)
		}
		if c, b := h.activate(email, d); c != 200 || b["replaced_device"] != true {
			t.Fatalf("eviction %d: %d %v", i+1, c, b)
		}
	}
	if c, b := h.activate(email, dev(4)); c != 429 || errCode(b) != "eviction_limit" {
		t.Fatalf("6th eviction: %d %v", c, b)
	}
	h.now = h.now.Add(31 * 24 * time.Hour) // the window passed
	if c, b := h.activate(email, dev(4)); c != 200 {
		t.Fatalf("after the window: %d %v", c, b)
	}
}

func TestRevokedLicenseCannotClaim(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	h.form(link+"/confirm", nil, nil)
	h.st.RevokeLicense(context.Background(), lid)
	if c, b := h.claim(verifier, dev(1)); c != 403 || errCode(b) != "license_revoked" {
		t.Fatalf("%d %v", c, b)
	}
}

func TestRefreshRules(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 3)
	c, b := h.activate("user@example.com", dev(1))
	if c != 200 {
		t.Fatal(c, b)
	}
	tok := b["token"].(string)
	if c, b := h.refresh(tok, dev(2)); c != 401 || errCode(b) != "invalid_token" {
		t.Fatalf("other device key: %d %v", c, b)
	}
	if c, b := h.refresh("abc.def", dev(1)); c != 401 || errCode(b) != "invalid_token" {
		t.Fatalf("garbage token: %d %v", c, b)
	}
	if c, b := h.post("/v1/refresh", map[string]string{"token": tok, "device_pubkey": "AAAA"}); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("unsupported key format: %d %v", c, b)
	}
	// An expired token is accepted when the state is fine.
	h.now = h.now.Add(h.cfg.TokenTTL + time.Hour)
	p, err := token.Verify(h.pub, tok)
	if err != nil || token.Validate(p, "premium", dev(1).b64(), h.now) != token.ErrExpired {
		t.Fatalf("old token must be expired: %v", err)
	}
	c, b = h.refresh(tok, dev(1))
	if c != 200 {
		t.Fatalf("%d %v", c, b)
	}
	np, err := token.Verify(h.pub, b["token"].(string))
	if err != nil || np.EXP != h.now.Add(h.cfg.TokenTTL).Unix() || token.Validate(np, "premium", dev(1).b64(), h.now) != nil {
		t.Fatalf("new token: %v %+v", err, np)
	}
	if err := h.st.RevokeLicense(context.Background(), lid); err != nil {
		t.Fatal(err)
	}
	if c, b := h.refresh(tok, dev(1)); c != 403 || errCode(b) != "license_revoked" {
		t.Fatalf("%d %v", c, b)
	}
}

func (h *harness) reclaim(tok string, d testDevice, signer testDevice, ts int64) (int, map[string]any) {
	return h.post("/v1/reclaim", map[string]any{"token": tok, "device_pubkey": d.b64(), "ts": ts, "proof": signer.proof(tok, ts)})
}

func TestReclaimEvictedDevice(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 1)
	h.activate("user@example.com", dev(1))
	h.activate("user@example.com", dev(2)) // evicts device 1
	tok1 := h.tokenFor(lid, dev(1))
	c, b := h.refresh(tok1, dev(1))
	if c != 403 || b["reclaimable"] != true {
		t.Fatalf("%d %v", c, b)
	}
	// A valid signature brings device 1 back and evicts device 2.
	c, b = h.reclaim(tok1, dev(1), dev(1), h.now.Unix())
	if c != 200 || b["replaced_device"] != true {
		t.Fatalf("reclaim: %d %v", c, b)
	}
	if p, err := token.Verify(h.pub, b["token"].(string)); err != nil || p.Dev != dev(1).b64() {
		t.Fatalf("token: %v", err)
	}
	if c, _ := h.refresh(h.tokenFor(lid, dev(2)), dev(2)); c != 403 {
		t.Fatalf("device 2 must now be revoked: %d", c)
	}
	// Reclaiming an active device is a plain renewal.
	if c, b := h.reclaim(tok1, dev(1), dev(1), h.now.Unix()); c != 200 || b["replaced_device"] != false {
		t.Fatalf("%d %v", c, b)
	}
}

func TestReclaimProofChecks(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 1)
	h.activate("user@example.com", dev(1))
	h.activate("user@example.com", dev(2))
	tok := h.tokenFor(lid, dev(1))
	now := h.now.Unix()
	// A signature made by another device.
	if c, b := h.reclaim(tok, dev(1), dev(2), now); c != 401 || errCode(b) != "invalid_proof" {
		t.Fatalf("foreign signature: %d %v", c, b)
	}
	// A signature over a different token.
	other := h.tokenFor(lid, dev(2))
	if c, b := h.post("/v1/reclaim", map[string]any{"token": tok, "device_pubkey": dev(1).b64(), "ts": now, "proof": dev(1).proof(other, now)}); c != 401 || errCode(b) != "invalid_proof" {
		t.Fatalf("signature over another token: %d %v", c, b)
	}
	// Timestamps outside the 5-minute window; the answer carries the server time.
	for _, ts := range []int64{now - 301, now + 301} {
		c, b := h.reclaim(tok, dev(1), dev(1), ts)
		if c != 401 || errCode(b) != "invalid_proof" || b["server_time"].(float64) != float64(now) {
			t.Fatalf("ts %d: %d %v", ts, c, b)
		}
	}
	if c, _ := h.reclaim(tok, dev(1), dev(1), now-299); c != 200 {
		t.Fatalf("a timestamp inside the window must pass: %d", c)
	}
	// Unsupported key sizes and a key that does not match the token.
	if c, b := h.post("/v1/reclaim", map[string]any{"token": tok, "device_pubkey": token.B64(make([]byte, 20)), "ts": now, "proof": "AAAA"}); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("%d %v", c, b)
	}
	if c, b := h.reclaim(tok, dev(2), dev(2), now); c != 401 || errCode(b) != "invalid_token" {
		t.Fatalf("dev must match the token: %d %v", c, b)
	}
}

func TestReclaimWindowAndLimit(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 1)
	h.activate("user@example.com", dev(1))
	h.activate("user@example.com", dev(2)) // eviction 1: device 1 out
	// Evictions 2..5 through reclaims.
	for i, d := range []testDevice{dev(1), dev(2), dev(1), dev(2)} {
		if c, b := h.reclaim(h.tokenFor(lid, d), d, d, h.now.Unix()); c != 200 || b["replaced_device"] != true {
			t.Fatalf("reclaim %d: %d %v", i, c, b)
		}
	}
	// Device 1 is revoked now; the 6th eviction in 30 days is refused.
	c, b := h.reclaim(h.tokenFor(lid, dev(1)), dev(1), dev(1), h.now.Unix())
	if c != 429 || errCode(b) != "eviction_limit" {
		t.Fatalf("%d %v", c, b)
	}
	// After 30 days the device may no longer reclaim.
	h.now = h.now.Add(31 * 24 * time.Hour)
	tok := h.tokenFor(lid, dev(1))
	if c, b := h.refresh(tok, dev(1)); c != 403 || b["reclaimable"] != false {
		t.Fatalf("%d %v", c, b)
	}
	c, b = h.reclaim(tok, dev(1), dev(1), h.now.Unix())
	if c != 403 || errCode(b) != "device_revoked" || b["reclaimable"] != false {
		t.Fatalf("%d %v", c, b)
	}
}

func TestReclaimEd25519(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 1)
	h.activate("user@example.com", edDev(1))
	h.activate("user@example.com", dev(2)) // evicts the Ed25519 device
	tok := h.tokenFor(lid, edDev(1))
	if c, b := h.reclaim(tok, edDev(1), edDev(1), h.now.Unix()); c != 200 || b["replaced_device"] != true {
		t.Fatalf("%d %v", c, b)
	}
}

func TestReclaimRevokedByAdminIsFinal(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 3)
	h.activate("user@example.com", dev(1))
	if err := h.st.RevokeDevice(context.Background(), lid, 1); err != nil {
		t.Fatal(err)
	}
	tok := h.tokenFor(lid, dev(1))
	if c, b := h.refresh(tok, dev(1)); c != 403 || b["reclaimable"] != false {
		t.Fatalf("%d %v", c, b)
	}
	if c, _ := h.reclaim(tok, dev(1), dev(1), h.now.Unix()); c != 403 {
		t.Fatalf("an administrator revocation must not be reclaimable: %d", c)
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	hdr := map[string]string{"X-Forwarded-For": "1.1.1.1, 2.2.2.2"}
	for _, trusted := range []bool{true, false} {
		h := newHarness(t, opts{trusted: trusted})
		got := h.srv.clientIP(newReq(hdr))
		want := "192.0.2.10"
		if trusted {
			want = "2.2.2.2"
		}
		if got != want {
			t.Errorf("trusted=%v: got %s want %s", trusted, got, want)
		}
	}
	h := newHarness(t, opts{trusted: true})
	if got := h.srv.clientIP(newReq(map[string]string{"X-Forwarded-For": "garbage"})); got != "192.0.2.10" {
		t.Errorf("unparseable XFF must fall back to RemoteAddr, got %s", got)
	}
	if got := h.srv.clientIP(newReq(nil)); got != "192.0.2.10" {
		t.Errorf("no XFF: %s", got)
	}
}

func TestHealthAndPubkey(t *testing.T) {
	h := newHarness(t, opts{})
	c, b := h.do("GET", "/v1/health", nil, nil)
	if c != 200 || b["ok"] != true || b["protocol"].(float64) != 1 {
		t.Fatalf("%d %v", c, b)
	}
	c, b = h.do("GET", "/v1/pubkey", nil, nil)
	if c != 200 || b["alg"] != "Ed25519" || b["kid"] != token.KID(h.pub) {
		t.Fatalf("%d %v", c, b)
	}
	if c, b := h.do("GET", "/v1/nope", nil, nil); c != 404 || errCode(b) != "not_found" {
		t.Fatalf("%d %v", c, b)
	}
	// The removed endpoints are gone.
	for _, name := range []string{"pay" + "ments", "rec" + "over", "activ" + "ate"} {
		p := "/v1/" + name
		if c, _ := h.post(p, map[string]string{}); c == 200 || c == 201 || c == 202 {
			t.Errorf("%s must not exist: %d", p, c)
		}
	}
}

func TestBodyTooLarge(t *testing.T) {
	h := newHarness(t, opts{})
	big := `{"verifier":"` + string(make([]byte, 20000)) + `"}`
	if c, _ := h.post("/v1/flow/claim", big); c != 400 {
		t.Fatalf("got %d", c)
	}
}

func TestHealthChecksDatabase(t *testing.T) {
	var logs bytes.Buffer
	h := newHarness(t, opts{logOut: &logs})
	if c, b := h.do("GET", "/v1/health", nil, nil); c != 200 || b["ok"] != true {
		t.Fatalf("%d %v", c, b)
	}
	h.st.Close()
	// The result is cached for a few seconds.
	if c, _ := h.do("GET", "/v1/health", nil, nil); c != 200 {
		t.Fatalf("cached result expected, got %d", c)
	}
	h.now = h.now.Add(4 * time.Second)
	c, b := h.do("GET", "/v1/health", nil, nil)
	if c != 503 || b["ok"] != false || b["protocol"].(float64) != 1 {
		t.Fatalf("%d %v", c, b)
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatal("a failed check must be logged")
	}
	if c, _ := h.do("GET", "/v1/health", nil, nil); c != 503 {
		t.Fatalf("the failure is cached too: %d", c)
	}
}

func TestHealthIgnoresClientCancel(t *testing.T) {
	var logs bytes.Buffer
	h := newHarness(t, opts{logOut: &logs})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("a cancelled client must not produce a failure: %d", rec.Code)
	}
	if c, b := h.do("GET", "/v1/health", nil, nil); c != 200 || b["ok"] != true {
		t.Fatalf("%d %v", c, b)
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Fatal("nothing must be logged as an error")
	}
}
