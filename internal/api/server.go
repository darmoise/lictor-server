// Package api implements the HTTP API (protocol v1) and the web pages.
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	netmail "net/mail"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/migrate"
	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/ratelimit"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

const (
	maxBody      = 16 << 10
	defaultLimit = 3
)

// Rate limits (events per hour unless noted; multiplied by config.RateMult).
const (
	limFlowStartIP     = 20
	limClaimChallenge  = 150
	limClaimIP         = 3000
	limActivateCodeIP  = 20
	limFailuresGlobal  = 2000 // failed activate_code / import attempts, all clients
	limReclaimIP       = 20
	limImportIP        = 10
	limRefreshIP       = 60
	limOfferIP         = 120
	limWebhookIP       = 300 // every webhook causes an outgoing YooKassa request
	limWebPostIP       = 20
	limFlowEmailPerHr  = 5
	limRestoreMailHour = 3
	restoreMailGap     = 60 * time.Second
	paidPollGap        = 3 * time.Second
	reclaimSkew        = 5 * 60 // seconds
	failuresKey        = "fail:global"
)

// Deps are the server dependencies.
type Deps struct {
	Cfg     *config.Config
	Store   *store.Store
	Mailer  mail.Mailer
	Pay     pay.PaymentProvider
	Import  migrate.ImportProvider // nil when disabled
	Now     func() time.Time       // nil: time.Now
	Log     *slog.Logger           // nil: slog.Default
	GenCode func() (string, error) // nil: NewActivationCode
}

// Server is the HTTP handler plus background work tracking.
type Server struct {
	Deps
	pub     ed25519.PublicKey
	kid     string
	limiter *ratelimit.Limiter
	wg      sync.WaitGroup

	recon          reconcileState
	reconcilePause time.Duration // between provider requests of one pass
	reconcileDelay time.Duration // before the first pass; 0 means 5 s

	healthMu sync.Mutex
	healthAt time.Time
	healthOK bool
}

// New builds a Server.
func New(d Deps) *Server {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.GenCode == nil {
		d.GenCode = NewActivationCode
	}
	pub := d.Cfg.SigningKey.Public().(ed25519.PublicKey)
	return &Server{Deps: d, pub: pub, kid: token.KID(pub), limiter: ratelimit.New(d.Now), reconcilePause: reconcilePause}
}

// Handler returns the routed handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/pubkey", s.pubkey)
	mux.HandleFunc("GET /v1/offer", s.offer)
	mux.HandleFunc("POST /v1/flow/start", s.flowStart)
	mux.HandleFunc("POST /v1/flow/claim", s.flowClaim)
	mux.HandleFunc("POST /v1/activate_code", s.activateCode)
	mux.HandleFunc("POST /v1/refresh", s.refresh)
	mux.HandleFunc("POST /v1/reclaim", s.reclaim)
	mux.HandleFunc("POST /v1/import/rustore", s.importRustore)
	mux.HandleFunc("POST /v1/webhooks/yookassa", s.yookassaWebhook)

	mux.HandleFunc("GET /f/{id}", htmlHeaders(s.flowPage))
	mux.HandleFunc("POST /f/{id}/email", htmlHeaders(s.flowEmail))
	mux.HandleFunc("POST /f/{id}/pay", htmlHeaders(s.flowPay))
	mux.HandleFunc("GET /c/{token}", htmlHeaders(s.confirmPage))
	mux.HandleFunc("POST /c/{token}/confirm", htmlHeaders(s.confirmPost))
	mux.HandleFunc("POST /c/{token}/deny", htmlHeaders(s.denyPost))
	mux.HandleFunc("GET /paid/{id}/{secret}", htmlHeaders(s.paidPage))
	mux.HandleFunc("GET /open", htmlHeaders(s.openPage))
	mux.HandleFunc("GET /open/{app_id}", htmlHeaders(s.openAppPage))
	mux.HandleFunc("GET /.well-known/assetlinks.json", s.assetLinks)
	mux.HandleFunc("GET /static/style.css", s.stylesheet)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			writeErr(w, http.StatusNotFound, "not_found", "no such endpoint")
			return
		}
		htmlHeaders(func(w http.ResponseWriter, r *http.Request) { s.notFoundPage(w) })(w, r)
	})
	return mux
}

// Wait blocks until background jobs (emails) finish or ctx ends.
func (s *Server) Wait(ctx context.Context) {
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		s.Log.Warn("shutdown: background jobs still running")
	}
}

func (s *Server) background(f func(ctx context.Context)) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				s.Log.Error("background job panicked", "panic", fmt.Sprint(r))
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		f(ctx)
	}()
}

func (s *Server) sendMail(to, template string, data map[string]string) {
	data = mail.WithContact(data, s.Cfg.Legal.SupportEmail, s.Cfg.Legal.SellerInfo)
	subject, body, err := mail.Message(template, data)
	if err != nil {
		s.Log.Error("render mail failed", "template", template, "err", err)
		return
	}
	s.background(func(ctx context.Context) {
		if err := s.Mailer.Send(ctx, to, subject, body); err != nil {
			s.Log.Error("send mail failed", "to", mail.Mask(to), "err", err)
		}
	})
}

func (s *Server) allow(key string, limit int) bool {
	return s.limiter.Allow(key, limit*s.Cfg.RateMult)
}

func (s *Server) allowIn(key string, limit int, window time.Duration) bool {
	return s.limiter.AllowIn(key, limit*s.Cfg.RateMult, window)
}

func (s *Server) failuresExceeded() bool {
	return s.limiter.Exceeded(failuresKey, limFailuresGlobal*s.Cfg.RateMult)
}

func (s *Server) recordFailure() { s.limiter.Record(failuresKey) }

func (s *Server) now() int64 { return s.Now().Unix() }

// clientIP returns the caller's address (the rightmost X-Forwarded-For entry
// when a trusted proxy is configured).
func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustedProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if ip := net.ParseIP(last); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitKey aggregates IPv6 addresses to their /64 prefix for rate limiting.
func limitKey(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (s *Server) limitIP(r *http.Request) string { return limitKey(s.clientIP(r)) }

// cleanLabel keeps a device label to letters, digits, spaces and ".-_()", at most 32 runes.
func cleanLabel(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || strings.ContainsRune(".-_()", r)) {
			continue
		}
		if n == 32 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func randomToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return token.B64(b[:])
}

func sha(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// paidSecret is the unguessable part of the payment return URL for a flow.
func (s *Server) paidSecret(flowID string) string {
	m := hmac.New(sha256.New, s.Cfg.CodeHMACKey)
	m.Write([]byte("paid\x00" + flowID))
	return token.B64(m.Sum(nil))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	writeJSONCached(w, status, "no-store", v) // responses may carry tokens
}

// writeJSONCached writes a JSON response with an explicit Cache-Control value.
func writeJSONCached(w http.ResponseWriter, status int, cacheControl string, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeErrX(w, status, code, msg, nil)
}

func writeErrX(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	body := map[string]any{"error": map[string]string{"code": code, "message": msg}}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, status, body)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body must be valid JSON of at most 16 KiB")
		return false
	}
	return true
}

// validEmail normalizes and validates an address.
func validEmail(s string) (string, bool) {
	e := store.NormalizeEmail(s)
	if len(e) > 254 {
		return "", false
	}
	a, err := netmail.ParseAddress(e)
	if err != nil || a.Address != e || a.Name != "" {
		return "", false
	}
	at := strings.LastIndex(e, "@")
	if !strings.Contains(e[at+1:], ".") {
		return "", false
	}
	return e, true
}

// decodeDeviceKey decodes a base64url device public key and checks its format
// (uncompressed P-256 point or raw Ed25519 key).
func decodeDeviceKey(s string) ([]byte, bool) {
	b, err := token.DecodeB64(s)
	if err != nil || token.ParseDeviceKey(b) != nil {
		return nil, false
	}
	return b, true
}

func (s *Server) appName(appID, product string) string {
	if a, ok := s.Cfg.AppByID(appID); ok {
		return a.Name
	}
	for _, a := range s.Cfg.Apps {
		if a.Product == product {
			return a.Name
		}
	}
	return product
}

// healthCacheTTL is how long a database check result is reused, so the public
// health endpoint cannot keep the single SQLite connection busy.
const healthCacheTTL = 3 * time.Second

func (s *Server) dbHealthy(ctx context.Context) bool {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	now := s.Now()
	if !s.healthAt.IsZero() && now.Sub(s.healthAt) < healthCacheTTL && !now.Before(s.healthAt) {
		return s.healthOK
	}
	// The check must not depend on the client: a dropped connection would
	// otherwise cache a false "database down" result for everybody.
	err := s.Store.Ping(context.WithoutCancel(ctx))
	if err != nil {
		s.Log.Error("health check: database does not answer", "err", err)
	}
	s.healthAt, s.healthOK = now, err == nil
	return s.healthOK
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if !s.dbHealthy(r.Context()) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "protocol": token.ProtocolVersion})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "protocol": token.ProtocolVersion})
}

func (s *Server) pubkey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"kid": s.kid, "alg": "Ed25519", "public_key": base64.StdEncoding.EncodeToString(s.pub)})
}
