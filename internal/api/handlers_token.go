package api

import (
	"errors"
	"net/http"

	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

func (s *Server) issueToken(l store.License, dev []byte) (string, error) {
	now := s.Now()
	return token.Sign(s.Cfg.SigningKey, token.Payload{
		V: token.ProtocolVersion, LID: l.ID, Product: l.Product, Dev: token.B64(dev),
		IAT: now.Unix(), EXP: now.Add(s.Cfg.TokenTTL).Unix(),
	})
}

// deviceResponse is the success body shared by claim, activate_code and import.
func (s *Server) deviceResponse(w http.ResponseWriter, res store.DeviceResult, dev []byte) {
	tok, err := s.issueToken(res.License, dev)
	if err != nil {
		s.Log.Error("sign token failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "could not issue token")
		return
	}
	masked := ""
	if res.License.Email != "" {
		masked = mail.Mask(res.License.Email)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "token": tok, "kid": s.kid,
		"license":         map[string]any{"id": res.License.ID, "product": res.License.Product, "device_limit": res.License.DeviceLimit, "devices_used": res.DevicesUsed},
		"replaced_device": res.Replaced, "email_masked": masked,
	})
}

// deviceError writes the API error for a failed device registration.
func (s *Server) deviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrEvictionLimit):
		writeErr(w, http.StatusTooManyRequests, "eviction_limit", "too many device replacements for this license; try again later")
	case errors.Is(err, store.ErrLicenseRevoked):
		writeErr(w, http.StatusForbidden, "license_revoked", "the license was revoked")
	default:
		s.Log.Error("device registration failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "storage error")
	}
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	if !s.allow("refresh:ip:"+s.limitIP(r), limRefreshIP) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	var req struct {
		Token        string `json:"token"`
		DevicePubkey string `json:"device_pubkey"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dev, ok := decodeDeviceKey(req.DevicePubkey)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", token.ErrDeviceKey.Error())
		return
	}
	invalid := func() {
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the token is not valid for this device")
	}
	// Signature and structure only: an expired token is fine, the database decides.
	p, err := token.Verify(s.pub, req.Token)
	if err != nil || token.B64(dev) != p.Dev {
		invalid()
		return
	}
	product, reclaimable, err := s.Store.Refresh(r.Context(), p.LID, dev, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		invalid()
		return
	case errors.Is(err, store.ErrDeviceRevoked):
		writeErrX(w, http.StatusForbidden, "device_revoked", "this device was removed from the license", map[string]any{"reclaimable": reclaimable})
		return
	case errors.Is(err, store.ErrLicenseRevoked):
		writeErr(w, http.StatusForbidden, "license_revoked", "the license was revoked")
		return
	case err != nil:
		s.Log.Error("refresh failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "storage error")
		return
	}
	if product != p.Product {
		invalid()
		return
	}
	tok, err := s.issueToken(store.License{ID: p.LID, Product: product}, dev)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", "could not issue token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": tok, "kid": s.kid})
}

func (s *Server) reclaim(w http.ResponseWriter, r *http.Request) {
	if !s.allow("reclaim:ip:"+s.limitIP(r), limReclaimIP) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	var req struct {
		Token        string `json:"token"`
		DevicePubkey string `json:"device_pubkey"`
		Label        string `json:"device_label"`
		TS           int64  `json:"ts"`
		Proof        string `json:"proof"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dev, ok := decodeDeviceKey(req.DevicePubkey)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", token.ErrDeviceKey.Error())
		return
	}
	p, err := token.Verify(s.pub, req.Token)
	if err != nil || token.B64(dev) != p.Dev {
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the token is not valid for this device")
		return
	}
	now := s.now()
	sig, sigErr := token.DecodeB64(req.Proof)
	skew := now - req.TS
	if sigErr != nil || skew > reclaimSkew || skew < -reclaimSkew || !token.VerifyDeviceProof(dev, token.ReclaimMessage(req.Token, req.TS), sig) {
		writeErrX(w, http.StatusUnauthorized, "invalid_proof", "the device signature is invalid or the timestamp is out of range", map[string]any{"server_time": now})
		return
	}
	res, err := s.Store.Reclaim(r.Context(), p.LID, store.DeviceParams{DevicePubkey: dev, Label: cleanLabel(req.Label), Now: now})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the token is not valid for this device")
		return
	case errors.Is(err, store.ErrDeviceRevoked):
		writeErrX(w, http.StatusForbidden, "device_revoked", "this device was removed from the license", map[string]any{"reclaimable": false})
		return
	case err != nil:
		s.deviceError(w, err)
		return
	}
	if res.License.Product != p.Product {
		writeErr(w, http.StatusUnauthorized, "invalid_token", "the token is not valid for this device")
		return
	}
	tok, err := s.issueToken(res.License, dev)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", "could not issue token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "kid": s.kid, "replaced_device": res.Replaced})
}
