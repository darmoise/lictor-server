package api

import (
	"crypto/sha256"
	"errors"
	"net/http"

	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

func (s *Server) flowStart(w http.ResponseWriter, r *http.Request) {
	if !s.allow("flowstart:ip:"+s.limitIP(r), limFlowStartIP) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	var req struct {
		AppID       string `json:"app_id"`
		Kind        string `json:"kind"`
		Challenge   string `json:"challenge"`
		DeviceLabel string `json:"device_label"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if _, ok := s.Cfg.AppByID(req.AppID); !ok {
		writeErr(w, http.StatusBadRequest, "unknown_app", "unknown app_id")
		return
	}
	ch, err := token.DecodeB64(req.Challenge)
	if (req.Kind != store.KindBuy && req.Kind != store.KindRestore) || err != nil || len(ch) != sha256.Size {
		writeErr(w, http.StatusBadRequest, "invalid_request", "kind must be buy or restore and challenge must be base64url of a 32-byte SHA-256")
		return
	}
	now := s.now()
	f := store.Flow{
		ID: randomToken(), AppID: req.AppID, Kind: req.Kind, State: store.StateCreated, Challenge: ch,
		DeviceLabel: cleanLabel(req.DeviceLabel), CreatedAt: now, ExpiresAt: now + store.FlowTTL,
	}
	switch err := s.Store.StartFlow(r.Context(), f); {
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusBadRequest, "invalid_request", "challenge was already used")
		return
	case err != nil:
		s.Log.Error("start flow failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal_error", "storage error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"flow_id": f.ID, "url": s.Cfg.PublicURL + "/f/" + f.ID, "expires_in": store.FlowTTL})
}

func (s *Server) flowClaim(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Verifier     string `json:"verifier"`
		DevicePubkey string `json:"device_pubkey"`
		DeviceLabel  string `json:"device_label"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	v, err := token.DecodeB64(req.Verifier)
	dev, ok := decodeDeviceKey(req.DevicePubkey)
	if err != nil || len(v) != 32 || !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", "verifier must be base64url of 32 bytes and device_pubkey a P-256 or Ed25519 key")
		return
	}
	ch := sha256.Sum256(v)
	// The IP budget is checked first: a flood of random verifiers must not create a
	// per-challenge entry for every request.
	if !s.allow("claim:ip:"+s.limitIP(r), limClaimIP) || !s.allow("claim:ch:"+token.B64(ch[:]), limClaimChallenge) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	status, res, err := s.Store.ClaimFlow(r.Context(), ch[:], store.DeviceParams{DevicePubkey: dev, Label: cleanLabel(req.DeviceLabel), Now: s.now()})
	if err != nil {
		s.deviceError(w, err)
		return
	}
	if status != store.ClaimOK {
		writeJSON(w, http.StatusOK, map[string]string{"status": string(status)})
		return
	}
	s.deviceResponse(w, res, dev)
}

func (s *Server) activateCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code         string `json:"code"`
		DevicePubkey string `json:"device_pubkey"`
		DeviceLabel  string `json:"device_label"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	dev, ok := decodeDeviceKey(req.DevicePubkey)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_request", token.ErrDeviceKey.Error())
		return
	}
	if !s.allow("actcode:ip:"+s.limitIP(r), limActivateCodeIP) || s.failuresExceeded() {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	invalid := func() {
		s.recordFailure()
		writeErr(w, http.StatusUnauthorized, "invalid_code", "the activation code is invalid or expired")
	}
	code, ok := NormalizeCode(req.Code)
	if !ok {
		invalid()
		return
	}
	res, err := s.Store.ActivateCode(r.Context(), code, store.DeviceParams{DevicePubkey: dev, Label: cleanLabel(req.DeviceLabel), Now: s.now()})
	if errors.Is(err, store.ErrInvalidCode) {
		invalid()
		return
	}
	if err != nil {
		s.deviceError(w, err)
		return
	}
	s.deviceResponse(w, res, dev)
}
