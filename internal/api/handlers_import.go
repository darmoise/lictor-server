package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/darmoise/lictor-server/internal/migrate"
	"github.com/darmoise/lictor-server/internal/store"
)

var (
	invoiceRe    = regexp.MustCompile(`^[0-9]{1,20}$`)
	purchaseIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// importRustore turns a RuStore purchase into a token. The purchase is
// identified by two values from the store SDK: the numeric invoiceId
// (purchase_ref, guessable) and the UUID purchaseId (purchase_id, the secret).
// The first import verifies both through the RuStore API; a repeat import of the
// same purchase is answered from the stored hash of purchase_id, without the API.
func (s *Server) importRustore(w http.ResponseWriter, r *http.Request) {
	if s.Import == nil {
		writeErr(w, http.StatusNotFound, "provider_disabled", "RuStore import is not configured")
		return
	}
	if !s.allow("import:ip:"+s.limitIP(r), limImportIP) || s.failuresExceeded() {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	var req struct {
		PurchaseRef  string `json:"purchase_ref"`
		PurchaseID   string `json:"purchase_id"`
		DevicePubkey string `json:"device_pubkey"`
		DeviceLabel  string `json:"device_label"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dev, ok := decodeDeviceKey(req.DevicePubkey)
	purchaseID := strings.ToLower(strings.TrimSpace(req.PurchaseID))
	if !ok || !invoiceRe.MatchString(req.PurchaseRef) || !purchaseIDRe.MatchString(purchaseID) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "purchase_ref (numeric invoiceId), purchase_id (UUID) and a valid device_pubkey are required")
		return
	}
	notVerified := func() {
		s.recordFailure()
		writeErr(w, http.StatusForbidden, "purchase_not_verified", "the purchase could not be verified")
	}
	hash := sha256.Sum256([]byte(purchaseID))
	dp := store.DeviceParams{DevicePubkey: dev, Label: cleanLabel(req.DeviceLabel), Now: s.now()}

	existing, err := s.Store.LicenseBySource(r.Context(), "rustore", req.PurchaseRef)
	switch {
	case err == nil:
		// Repeat import: no store API call, the stored hash of purchase_id decides.
		if subtle.ConstantTimeCompare(hash[:], existing.PurchaseSecretHash) != 1 {
			notVerified()
			return
		}
		res, err := s.Store.AddDevice(r.Context(), existing.ID, dp)
		if err != nil {
			s.deviceError(w, err)
			return
		}
		s.deviceResponse(w, res, dev)
		return
	case !errors.Is(err, store.ErrNotFound):
		s.Log.Error("import lookup failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "storage error")
		return
	}

	vp, err := s.Import.Verify(r.Context(), req.PurchaseRef)
	if errors.Is(err, migrate.ErrNotVerified) {
		notVerified()
		return
	}
	if err != nil {
		s.Log.Error("rustore verify failed", "err", err)
		writeErr(w, http.StatusBadGateway, "provider_error", "store API error")
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(vp.PurchaseID)), []byte(purchaseID)) != 1 {
		notVerified()
		return
	}
	product, mapped := s.Cfg.RuStore.ProductMap[vp.ProductID]
	if !mapped {
		s.Log.Warn("rustore purchase has unmapped product", "item", vp.ProductID)
		notVerified()
		return
	}
	res, err := s.Store.ImportLicense(r.Context(), store.License{
		ID: store.NewID(), Product: product, DeviceLimit: defaultLimit, Source: "rustore", SourceRef: req.PurchaseRef,
		CreatedAt: s.now(), PurchaseSecretHash: hash[:],
	}, dp)
	if err != nil {
		s.deviceError(w, err)
		return
	}
	s.Log.Info("license imported", "source", "rustore", "product", product)
	s.deviceResponse(w, res, dev)
}
