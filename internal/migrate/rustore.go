package migrate

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var invoiceRe = regexp.MustCompile(`^[0-9]{1,20}$`)

// RuStore verifies purchases through the RuStore public API.
//
// Auth: POST /public/auth with keyId, timestamp and an RSA SHA-512 (PKCS#1 v1.5)
// signature over keyId+timestamp; the returned JWE token is opaque and lives 900 s.
// Purchase lookup: GET /public/v2/invoices/{invoiceId} (the purchase_ref is the invoiceId).
// The response also carries purchaseId (a UUID the store SDK gives to the app); the
// server uses it as the second, non-guessable identifier of a purchase.
type RuStore struct {
	Base       string
	KeyID      string
	PrivateKey *rsa.PrivateKey
	AppID      string // optional: when set, the invoice must belong to this appId
	Client     *http.Client
	Now        func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (r *RuStore) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *RuStore) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (r *RuStore) authToken(ctx context.Context, force bool) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !force && r.token != "" && r.now().Before(r.expires) {
		return r.token, nil
	}
	ts := r.now().Format("2006-01-02T15:04:05.000-07:00")
	sum := sha512.Sum512([]byte(r.KeyID + ts))
	sig, err := rsa.SignPKCS1v15(rand.Reader, r.PrivateKey, crypto.SHA512, sum[:])
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{"keyId": r.KeyID, "timestamp": ts, "signature": base64.StdEncoding.EncodeToString(sig)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Base+"/public/auth", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		Code string `json:"code"`
		Body struct {
			JWE string `json:"jwe"`
			TTL int    `json:"ttl"`
		} `json:"body"`
	}
	if err := r.doJSON(req, &out); err != nil {
		return "", err
	}
	if out.Code != "OK" || out.Body.JWE == "" {
		return "", fmt.Errorf("rustore: auth rejected (code %q)", out.Code)
	}
	ttl := time.Duration(out.Body.TTL) * time.Second
	if ttl <= 0 || ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	r.token = out.Body.JWE
	r.expires = r.now().Add(ttl - 30*time.Second)
	return r.token, nil
}

func (r *RuStore) doJSON(req *http.Request, out any) error {
	resp, err := r.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	// RuStore reports business errors in the JSON "code" field, sometimes with HTTP 4xx.
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("rustore: unexpected response (status %d)", resp.StatusCode)
	}
	return nil
}

type invoiceResp struct {
	Code string `json:"code"`
	Body *struct {
		InvoiceStatus string      `json:"invoiceStatus"`
		AppID         json.Number `json:"appId"`
		PurchaseID    string      `json:"purchaseId"`
		Order         struct {
			ItemCode string `json:"itemCode"`
		} `json:"order"`
	} `json:"body"`
}

// Verify implements ImportProvider.
func (r *RuStore) Verify(ctx context.Context, ref string) (VerifiedPurchase, error) {
	if !invoiceRe.MatchString(ref) {
		return VerifiedPurchase{}, ErrNotVerified
	}
	for attempt := 0; ; attempt++ {
		tok, err := r.authToken(ctx, attempt > 0)
		if err != nil {
			return VerifiedPurchase{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Base+"/public/v2/invoices/"+url.PathEscape(ref), nil)
		if err != nil {
			return VerifiedPurchase{}, err
		}
		req.Header.Set("Public-Token", tok)
		var out invoiceResp
		if err := r.doJSON(req, &out); err != nil {
			return VerifiedPurchase{}, err
		}
		switch out.Code {
		case "OK":
		case "NOT_FOUND", "BAD_REQUEST":
			return VerifiedPurchase{}, ErrNotVerified
		default:
			if attempt == 0 { // most likely an expired token: re-authenticate once
				continue
			}
			return VerifiedPurchase{}, fmt.Errorf("rustore: request failed (code %q)", out.Code)
		}
		if out.Body == nil || !strings.EqualFold(out.Body.InvoiceStatus, "confirmed") || out.Body.Order.ItemCode == "" {
			return VerifiedPurchase{}, ErrNotVerified
		}
		if r.AppID != "" && out.Body.AppID.String() != r.AppID {
			return VerifiedPurchase{}, ErrNotVerified
		}
		return VerifiedPurchase{ID: ref, ProductID: out.Body.Order.ItemCode, PurchaseID: out.Body.PurchaseID}, nil
	}
}
