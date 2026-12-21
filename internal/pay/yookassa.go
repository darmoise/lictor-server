package pay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Yookassa is a PaymentProvider backed by the YooKassa API (v3).
type Yookassa struct {
	Base        string
	ShopID      string
	SecretKey   string
	ReceiptMode string // "none" | "basic"
	VatCode     int
	Client      *http.Client
}

type amount struct {
	Value    string `json:"value"`
	Currency string `json:"currency"`
}

func (y *Yookassa) client() *http.Client {
	if y.Client != nil {
		return y.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (y *Yookassa) do(ctx context.Context, method, path string, idem string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, y.Base+path, rd)
	if err != nil {
		return err
	}
	req.SetBasicAuth(y.ShopID, y.SecretKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotence-Key", idem)
	}
	resp, err := y.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("yookassa: unexpected status %d", resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// CreatePayment calls POST /v3/payments with capture enabled.
func (y *Yookassa) CreatePayment(ctx context.Context, r CreateRequest) (Created, error) {
	body := map[string]any{
		"amount":       amount{r.Amount, r.Currency},
		"capture":      true,
		"confirmation": map[string]string{"type": "redirect", "return_url": r.ReturnURL},
		"description":  r.Description,
		"metadata":     map[string]string{"lictor": "1", "product": r.Product, "email": r.Email, "app_id": r.AppID, "flow_id": r.FlowID},
	}
	if y.ReceiptMode == "basic" {
		desc := r.Description
		if len(desc) > 128 {
			desc = desc[:128]
		}
		body["receipt"] = map[string]any{
			"customer": map[string]string{"email": r.Email},
			"items": []map[string]any{{
				"description": desc,
				"quantity":    "1.00",
				"amount":      amount{r.Amount, r.Currency},
				"vat_code":    y.VatCode,
			}},
		}
	}
	var out struct {
		ID           string `json:"id"`
		Confirmation struct {
			URL string `json:"confirmation_url"`
		} `json:"confirmation"`
	}
	if err := y.do(ctx, http.MethodPost, "/v3/payments", r.IdempotenceKey, body, &out); err != nil {
		return Created{}, err
	}
	if out.ID == "" || out.Confirmation.URL == "" {
		return Created{}, fmt.Errorf("yookassa: response has no id or confirmation url")
	}
	return Created{ID: out.ID, ConfirmationURL: out.Confirmation.URL}, nil
}

// GetPayment calls GET /v3/payments/{id}.
func (y *Yookassa) GetPayment(ctx context.Context, id string) (Payment, error) {
	var out struct {
		ID       string            `json:"id"`
		Status   string            `json:"status"`
		Paid     bool              `json:"paid"`
		Amount   amount            `json:"amount"`
		Metadata map[string]string `json:"metadata"`
	}
	if err := y.do(ctx, http.MethodGet, "/v3/payments/"+url.PathEscape(id), "", nil, &out); err != nil {
		return Payment{}, err
	}
	return Payment{ID: out.ID, Status: out.Status, Paid: out.Paid, Amount: out.Amount.Value, Currency: out.Amount.Currency, Metadata: out.Metadata}, nil
}
