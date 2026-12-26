package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/store"
)

var flowIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)

func (s *Server) yookassaWebhook(w http.ResponseWriter, r *http.Request) {
	// Each accepted request triggers an outgoing call with the shop credentials, so the
	// per-IP budget counts every request, valid or not.
	if !s.allow("webhook:ip:"+s.limitIP(r), limWebhookIP) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body too large")
		return
	}
	var ev struct {
		Event  string `json:"event"`
		Object struct {
			ID string `json:"id"`
		} `json:"object"`
	}
	if json.Unmarshal(raw, &ev) != nil || ev.Event != "payment.succeeded" || ev.Object.ID == "" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	// Never trust the webhook body: decide only from the provider's own answer.
	p, err := s.Pay.GetPayment(r.Context(), ev.Object.ID)
	if err != nil {
		s.Log.Error("yookassa lookup failed", "payment", ev.Object.ID, "err", err)
		writeErr(w, http.StatusBadGateway, "provider_error", "payment provider error")
		return
	}
	if p.ID != ev.Object.ID {
		s.Log.Warn("payment id mismatch", "payment", ev.Object.ID)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	if _, err := s.fulfillPayment(r.Context(), p); err != nil {
		s.Log.Error("fulfill payment failed", "payment", p.ID, "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "storage error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// fulfillPayment verifies a payment that was re-read from the provider and, if
// it is a valid paid order, creates the license and confirms the flow. It is
// idempotent. The bool tells whether the payment passed all checks.
func (s *Server) fulfillPayment(ctx context.Context, p pay.Payment) (bool, error) {
	prod, known := s.Cfg.Products[p.Metadata["product"]]
	email, emailOK := validEmail(p.Metadata["email"])
	wantMinor, _ := config.ParseAmount(prod.Price)
	gotMinor, amountOK := config.ParseAmount(p.Amount)
	if p.Status == "succeeded" && p.Paid && p.Metadata["lictor"] == "1" && known && emailOK &&
		(!amountOK || gotMinor != wantMinor || p.Currency != prod.Currency) {
		s.logRejected(ctx, slog.LevelError, "paid payment does not match the configured price: no license issued, handle it manually (was the price changed in LICTOR_PRODUCTS?)",
			"payment", p.ID, "product", prod.ID, "paid", p.Amount+" "+p.Currency, "expected", prod.Price+" "+prod.Currency)
		return false, nil
	}
	if p.Status != "succeeded" || !p.Paid || p.Metadata["lictor"] != "1" || !known || !emailOK || !amountOK ||
		gotMinor != wantMinor || p.Currency != prod.Currency {
		s.logRejected(ctx, slog.LevelWarn, "payment rejected", "payment", p.ID, "status", p.Status)
		return false, nil
	}
	flowID := p.Metadata["flow_id"]
	if !flowIDRe.MatchString(flowID) {
		flowID = ""
	}
	res, err := s.Store.FulfillPayment(ctx, store.FulfillParams{
		PaymentID: p.ID, Email: email, Product: prod.ID, FlowID: flowID, Now: s.now(), NewID: store.NewID(), Gen: s.GenCode,
	})
	if err != nil {
		return false, err
	}
	data := map[string]string{"App": s.appName(p.Metadata["app_id"], prod.ID)}
	switch {
	case res.FlowConfirmed:
		data["Code"] = FormatCode(res.Code)
		s.Log.Info("purchase confirmed", "flow", flowID, "email", mail.Mask(email))
		s.sendMail(email, "purchase", data)
	case res.Inserted:
		s.Log.Info("license issued without flow", "email", mail.Mask(email), "product", prod.ID)
		s.sendMail(email, "purchase", data)
	}
	return true, nil
}
