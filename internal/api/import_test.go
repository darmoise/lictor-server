package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/migrate"
)

const purchaseUUID = "550e8400-e29b-41d4-a716-446655440000"

type fakeImport struct {
	items map[string]migrate.VerifiedPurchase // invoiceId -> purchase
	err   error
	calls int
}

func (f *fakeImport) Verify(_ context.Context, ref string) (migrate.VerifiedPurchase, error) {
	f.calls++
	if f.err != nil {
		return migrate.VerifiedPurchase{}, f.err
	}
	if p, ok := f.items[ref]; ok {
		return p, nil
	}
	return migrate.VerifiedPurchase{}, migrate.ErrNotVerified
}

func newImportFake() *fakeImport {
	return &fakeImport{items: map[string]migrate.VerifiedPurchase{
		"1001": {ID: "1001", ProductID: "premium_item", PurchaseID: purchaseUUID},
		"1002": {ID: "1002", ProductID: "unmapped_item", PurchaseID: "11111111-2222-4333-8444-555555555555"},
	}}
}

func (h *harness) importReq(ref, pid string, d testDevice) (int, map[string]any) {
	return h.post("/v1/import/rustore", map[string]string{"purchase_ref": ref, "purchase_id": pid, "device_pubkey": d.b64()})
}

func TestImportRuStore(t *testing.T) {
	fake := newImportFake()
	h := newHarness(t, opts{imp: fake})
	c, b := h.importReq("1001", purchaseUUID, dev(1))
	if c != 200 || b["status"] != "ok" || b["email_masked"] != "" || b["token"] == nil {
		t.Fatalf("first import: %d %v", c, b)
	}
	if fake.calls != 1 {
		t.Fatalf("API calls: %d", fake.calls)
	}
	lic := b["license"].(map[string]any)
	// Repeat import needs no store API: it works even when the API is down.
	fake.err = fmt.Errorf("store API is down")
	c, b = h.importReq("1001", "550E8400-E29B-41D4-A716-446655440000", dev(1))
	if c != 200 || b["license"].(map[string]any)["id"] != lic["id"] || fake.calls != 1 {
		t.Fatalf("repeat import: %d %v calls=%d", c, b, fake.calls)
	}
	// A second device is allowed; the limit of 3 evicts the oldest.
	for i := byte(2); i <= 4; i++ {
		h.now = h.now.Add(time.Minute)
		c, b = h.importReq("1001", purchaseUUID, dev(i))
		if c != 200 {
			t.Fatalf("device %d: %d %v", i, c, b)
		}
	}
	if b["replaced_device"] != true {
		t.Fatalf("the 4th device must evict: %v", b)
	}
	// A wrong purchase_id never yields a token, with or without the API.
	if c, b := h.importReq("1001", "11111111-2222-4333-8444-555555555555", dev(5)); c != 403 || errCode(b) != "purchase_not_verified" {
		t.Fatalf("repeat with a wrong purchase_id: %d %v", c, b)
	}
	fake.err = nil
	if c, b := h.importReq("1002", purchaseUUID, dev(5)); c != 403 || errCode(b) != "purchase_not_verified" {
		t.Fatalf("first import with a wrong purchase_id: %d %v", c, b)
	}
	if c, b := h.importReq("1002", "11111111-2222-4333-8444-555555555555", dev(5)); c != 403 || errCode(b) != "purchase_not_verified" {
		t.Fatalf("unmapped product: %d %v", c, b)
	}
	if c, b := h.importReq("9999", purchaseUUID, dev(5)); c != 403 || errCode(b) != "purchase_not_verified" {
		t.Fatalf("unknown invoice: %d %v", c, b)
	}
}

func TestImportRevokedLicense(t *testing.T) {
	h := newHarness(t, opts{imp: newImportFake()})
	_, b := h.importReq("1001", purchaseUUID, dev(1))
	id := b["license"].(map[string]any)["id"].(string)
	h.st.RevokeLicense(context.Background(), id)
	if c, b := h.importReq("1001", purchaseUUID, dev(2)); c != 403 || errCode(b) != "license_revoked" {
		t.Fatalf("%d %v", c, b)
	}
}

func TestImportNeedsSecondIdentifier(t *testing.T) {
	fake := newImportFake()
	h := newHarness(t, opts{imp: fake})
	for _, body := range []map[string]string{
		{"purchase_ref": "1001", "device_pubkey": dev(1).b64()},
		{"purchase_ref": "1001", "purchase_id": "not-a-uuid", "device_pubkey": dev(1).b64()},
		{"purchase_ref": "abc", "purchase_id": purchaseUUID, "device_pubkey": dev(1).b64()},
		{"purchase_ref": "1001", "purchase_id": purchaseUUID, "device_pubkey": "AAAA"},
	} {
		if c, b := h.post("/v1/import/rustore", body); c != 400 || errCode(b) != "invalid_request" {
			t.Errorf("%v: %d %v", body, c, b)
		}
	}
	if fake.calls != 0 {
		t.Fatal("the API must not be called for malformed requests")
	}
}

func TestImportDisabled(t *testing.T) {
	h := newHarness(t, opts{})
	if c, b := h.importReq("1001", purchaseUUID, dev(1)); c != 404 || errCode(b) != "provider_disabled" {
		t.Fatalf("%d %v", c, b)
	}
}

func TestImportLimitsAndProviderError(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1, imp: &fakeImport{err: context.DeadlineExceeded}})
	if c, b := h.importReq("1001", purchaseUUID, dev(1)); c != 502 || errCode(b) != "provider_error" {
		t.Fatalf("%d %v", c, b)
	}
	var last int
	for i := 0; i < 11; i++ {
		last, _ = h.importReq("1001", purchaseUUID, dev(1))
	}
	if last != 429 {
		t.Fatalf("per-IP limit: %d", last)
	}
	// Failed attempts feed the global counter.
	h2 := newHarness(t, opts{rateMult: 1, trusted: true, imp: newImportFake()})
	for i := 0; i < 2000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		h2.do("POST", "/v1/import/rustore", map[string]string{"purchase_ref": "5555", "purchase_id": purchaseUUID, "device_pubkey": dev(1).b64()}, map[string]string{"X-Forwarded-For": ip})
	}
	c, _ := h2.do("POST", "/v1/import/rustore", map[string]string{"purchase_ref": "1001", "purchase_id": purchaseUUID, "device_pubkey": dev(1).b64()}, map[string]string{"X-Forwarded-For": "10.200.0.1"})
	if c != 429 {
		t.Fatalf("global failure limit: %d", c)
	}
}

// TestRuStoreProviderHTTP exercises the real RuStore client against a fake server.
func TestRuStoreProviderHTTP(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var authCalls int
	status := "CONFIRMED"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/public/auth":
			authCalls++
			var in struct{ KeyID, Timestamp, Signature string }
			json.NewDecoder(r.Body).Decode(&in)
			sig, _ := base64.StdEncoding.DecodeString(in.Signature)
			sum := sha512.Sum512([]byte(in.KeyID + in.Timestamp))
			if in.KeyID != "key1" || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA512, sum[:], sig) != nil {
				w.Write([]byte(`{"code":"ERROR","message":"Signature encode error"}`))
				return
			}
			w.Write([]byte(`{"code":"OK","body":{"jwe":"opaque-token","ttl":900}}`))
		case r.URL.Path == "/public/v2/invoices/1001":
			if r.Header.Get("Public-Token") != "opaque-token" {
				w.Write([]byte(`{"code":"ERROR","message":"Jwe token is expired"}`))
				return
			}
			w.Write([]byte(`{"code":"OK","body":{"invoiceId":1001,"invoiceStatus":"` + status + `","appId":42,"purchaseId":"` + purchaseUUID + `","order":{"itemCode":"premium_item"}}}`))
		default:
			w.Write([]byte(`{"code":"NOT_FOUND","message":"no such invoice"}`))
		}
	}))
	defer ts.Close()
	rs := &migrate.RuStore{Base: ts.URL, KeyID: "key1", PrivateKey: key, AppID: "42", Now: func() time.Time { return time.Unix(1700000000, 0) }}
	vp, err := rs.Verify(context.Background(), "1001")
	if err != nil || vp.ProductID != "premium_item" || vp.PurchaseID != purchaseUUID {
		t.Fatalf("%v %+v", err, vp)
	}
	rs.Verify(context.Background(), "1001")
	if authCalls != 1 {
		t.Fatalf("token must be cached, auth calls: %d", authCalls)
	}
	if _, err := rs.Verify(context.Background(), "2002"); err != migrate.ErrNotVerified {
		t.Fatalf("unknown invoice: %v", err)
	}
	if _, err := rs.Verify(context.Background(), "../x"); err != migrate.ErrNotVerified {
		t.Fatalf("bad ref: %v", err)
	}
	status = "EXECUTED"
	if _, err := rs.Verify(context.Background(), "1001"); err != migrate.ErrNotVerified {
		t.Fatalf("unpaid invoice: %v", err)
	}
	status = "CONFIRMED"
	rs.AppID = "43"
	if _, err := rs.Verify(context.Background(), "1001"); err != migrate.ErrNotVerified {
		t.Fatalf("foreign app: %v", err)
	}
}
