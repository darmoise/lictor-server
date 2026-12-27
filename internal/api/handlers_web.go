package api

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/mail"
	"github.com/darmoise/lictor-server/internal/pay"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/web"
)

// htmlHeaders adds the security headers every HTML page carries.
func htmlHeaders(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Content-Type-Options", "nosniff")
		// No form-action: it would block the redirect to the payment page.
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		h(w, r)
	}
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p web.Page) {
	p.OpenURL = s.Cfg.PublicURL + "/open"
	if p.AppID != "" {
		p.OpenURL += "/" + p.AppID
	}
	p.Footer = s.footer()
	out, err := web.Render(name, p)
	if err != nil {
		s.Log.Error("render page failed", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(out)
}

// footer copies the configured legal information into the page footer.
func (s *Server) footer() web.Footer {
	l := s.Cfg.Legal
	f := web.Footer{Seller: l.SellerInfo, Support: l.SupportEmail}
	for _, k := range l.Links {
		f.Links = append(f.Links, web.Link{Name: k.Name, URL: k.URL})
	}
	return f
}

func (s *Server) notFoundPage(w http.ResponseWriter) {
	s.render(w, http.StatusNotFound, "notfound", web.Page{})
}

// statePage shows a short message page; msg is a key of templates/flow_state.html.
func (s *Server) statePage(w http.ResponseWriter, status int, msg string) {
	s.render(w, status, "flow_state", web.Page{Msg: msg})
}

// statePageFor is statePage for a known app: the "open the app" link then
// points to /open/<app_id>.
func (s *Server) statePageFor(w http.ResponseWriter, status int, msg string, app config.App) {
	s.render(w, status, "flow_state", web.Page{Msg: msg, AppID: app.ID})
}

func (s *Server) expiredPage(w http.ResponseWriter) { s.statePage(w, http.StatusGone, "expired") }

func (s *Server) tooManyPage(w http.ResponseWriter) {
	s.statePage(w, http.StatusTooManyRequests, "toomany")
}

// originOK implements the CSRF check for web POSTs.
//
// Sec-Fetch-Site (compared case-insensitively, empty means absent) decides first:
// "same-origin" and "none" go on to the Origin check, any other value (cross-site,
// same-site, unknown) is rejected, so a sibling subdomain cannot post either.
//
// Origin is then accepted when it is absent, "null" or equal to the public URL.
// The pages are served with Referrer-Policy: no-referrer, and browsers send
// "Origin: null" on a same-origin form POST under that policy, so "null" must be
// accepted; it is only reachable here when Sec-Fetch-Site is same-origin/none or
// missing. The literal "null" is matched exactly (NULL and Null are mismatches),
// unlike Sec-Fetch-Site, which is lower-cased. Requests with neither header are
// accepted as before (non-browser clients).
//
// Residual risk: an old browser that sends no Sec-Fetch-Site and "Origin: null"
// from a sandboxed or redirected context passes the check. Mitigations: flow ids
// are unguessable and POSTs are rate limited.
func (s *Server) originOK(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "same-origin", "none", "":
		return s.originMatches(r.Header.Get("Origin"))
	default:
		return false
	}
}

// originMatches reports whether an Origin header value is acceptable: empty,
// exactly "null", or an origin equal to the public URL.
func (s *Server) originMatches(o string) bool {
	if o == "" || o == "null" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host != "" && config.OriginOf(u) == s.Cfg.PublicURL
}

// formPost runs the common checks of web POSTs and parses the form. limitName
// selects the per-IP budget (20 per hour); an empty name means no IP limit.
func (s *Server) formPost(w http.ResponseWriter, r *http.Request, limitName string) bool {
	if !s.originOK(r) {
		s.statePage(w, http.StatusForbidden, "forbidden")
		return false
	}
	if limitName != "" && !s.allow(limitName+":ip:"+s.limitIP(r), limWebPostIP) {
		s.tooManyPage(w)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		s.statePage(w, http.StatusBadRequest, "badform")
		return false
	}
	return true
}

// loadFlow returns the flow addressed by the path parameter, or writes a 404 page.
func (s *Server) loadFlow(w http.ResponseWriter, r *http.Request) (store.Flow, config.App, bool) {
	id := r.PathValue("id")
	if !flowIDRe.MatchString(id) {
		s.notFoundPage(w)
		return store.Flow{}, config.App{}, false
	}
	f, err := s.Store.FlowByID(r.Context(), id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.Log.Error("load flow failed", "err", err)
		}
		s.notFoundPage(w)
		return f, config.App{}, false
	}
	app, ok := s.Cfg.AppByID(f.AppID)
	if !ok {
		s.notFoundPage(w)
		return f, app, false
	}
	return f, app, true
}

func (s *Server) flowPage(w http.ResponseWriter, r *http.Request) {
	f, app, ok := s.loadFlow(w, r)
	if !ok {
		return
	}
	now := s.now()
	if f.ExpiresAt <= now {
		s.expiredPage(w)
		return
	}
	switch f.State {
	case store.StateConfirmed, store.StateClaimed:
		s.statePageFor(w, http.StatusOK, "open", app)
	case store.StateFailed, store.StateDenied:
		s.statePage(w, http.StatusOK, "closed")
	case store.StateCreated:
		s.emailForm(w, f, app, "")
	default: // email_sent
		if f.Kind == store.KindRestore {
			s.render(w, http.StatusOK, "flow_sent", web.Page{AppName: app.Name})
		} else if f.PaymentID == "" && r.URL.Query().Get("edit") == "1" {
			s.emailForm(w, f, app, "")
		} else {
			s.confirmEmailPage(w, f, app)
		}
	}
}

func (s *Server) emailForm(w http.ResponseWriter, f store.Flow, app config.App, formError string) {
	s.render(w, http.StatusOK, "flow_email", web.Page{AppName: app.Name, Kind: f.Kind, Email: f.Email,
		EmailAction: "/f/" + f.ID + "/email", FormError: formError})
}

func (s *Server) confirmEmailPage(w http.ResponseWriter, f store.Flow, app config.App) {
	p := web.Page{AppName: app.Name, Email: f.Email, PayAction: "/f/" + f.ID + "/pay"}
	if f.PaymentID == "" {
		p.EditURL = "/f/" + f.ID + "?edit=1"
	}
	s.render(w, http.StatusOK, "flow_confirm_email", p)
}

func (s *Server) flowEmail(w http.ResponseWriter, r *http.Request) {
	f, app, ok := s.loadFlow(w, r)
	if !ok || !s.formPost(w, r, "web:email") {
		return
	}
	if f.ExpiresAt <= s.now() {
		s.expiredPage(w)
		return
	}
	if f.State != store.StateCreated && f.State != store.StateEmailSent {
		s.statePageFor(w, http.StatusOK, "processed", app)
		return
	}
	if f.Kind == store.KindBuy && f.PaymentID != "" {
		s.confirmEmailPage(w, f, app) // the e-mail cannot change once a payment exists
		return
	}
	email, valid := validEmail(r.PostFormValue("email"))
	if !valid {
		s.emailForm(w, f, app, "email_invalid")
		return
	}
	// Per-address and per-flow budgets are fixed (not scaled by LICTOR_RATE_MULT).
	perFlow := s.limiter.Allow("flowemail:"+f.ID, limFlowEmailPerHr)
	if f.Kind == store.KindBuy {
		if !perFlow {
			s.emailForm(w, f, app, "email_toomany")
			return
		}
		has, err := s.Store.HasActiveLicense(r.Context(), email, app.Product)
		if err != nil {
			s.Log.Error("license lookup failed", "err", err)
			s.statePage(w, http.StatusInternalServerError, "error")
			return
		}
		if has {
			s.render(w, http.StatusOK, "flow_exists", web.Page{AppName: app.Name})
			return
		}
		if _, err := s.Store.SetFlowEmail(r.Context(), f.ID, email, nil); err != nil {
			s.Log.Error("set flow email failed", "err", err)
			s.statePage(w, http.StatusInternalServerError, "error")
			return
		}
		f.Email = email
		s.confirmEmailPage(w, f, app)
		return
	}
	// restore: the answer is the same whether or not a license exists.
	var confirm []byte
	var tok string
	has, err := s.Store.HasActiveLicense(r.Context(), email, app.Product)
	if err != nil {
		s.Log.Error("license lookup failed", "err", err)
	}
	if err == nil && has && perFlow &&
		s.limiter.AllowIn("restore:gap:"+email, 1, restoreMailGap) && s.limiter.Allow("restore:hour:"+email, limRestoreMailHour) {
		tok = randomToken()
		confirm = sha(tok)
	}
	if _, err := s.Store.SetFlowEmail(r.Context(), f.ID, email, confirm); err != nil {
		s.Log.Error("set flow email failed", "err", err)
	} else if tok != "" {
		s.sendMail(email, "restore", map[string]string{"App": app.Name, "Link": s.Cfg.PublicURL + "/c/" + tok, "Host": s.host()})
		s.Log.Info("restore mail queued", "flow", f.ID, "email", mail.Mask(email))
	}
	s.render(w, http.StatusOK, "flow_sent", web.Page{AppName: app.Name})
}

func (s *Server) host() string {
	u, err := url.Parse(s.Cfg.PublicURL)
	if err != nil {
		return s.Cfg.PublicURL
	}
	return u.Host
}

func (s *Server) flowPay(w http.ResponseWriter, r *http.Request) {
	f, app, ok := s.loadFlow(w, r)
	if !ok || !s.formPost(w, r, "") {
		return
	}
	if f.Kind != store.KindBuy {
		s.notFoundPage(w)
		return
	}
	if f.ExpiresAt <= s.now() {
		s.expiredPage(w)
		return
	}
	if f.PayURL != "" && f.State == store.StateEmailSent {
		http.Redirect(w, r, f.PayURL, http.StatusSeeOther)
		return
	}
	if f.State != store.StateEmailSent || f.Email == "" {
		http.Redirect(w, r, "/f/"+f.ID, http.StatusSeeOther)
		return
	}
	prod := s.Cfg.Products[app.Product]
	c, err := s.Pay.CreatePayment(r.Context(), pay.CreateRequest{
		IdempotenceKey: f.ID, Email: f.Email, Product: prod.ID, Description: prod.Description,
		Amount: prod.Price, Currency: prod.Currency,
		ReturnURL: s.Cfg.PublicURL + "/paid/" + f.ID + "/" + s.paidSecret(f.ID), FlowID: f.ID, AppID: app.ID,
	})
	if err != nil {
		s.Log.Error("create payment failed", "flow", f.ID, "err", err)
		s.statePage(w, http.StatusBadGateway, "pay_create_failed")
		return
	}
	stored, err := s.Store.SetFlowPayment(r.Context(), f.ID, c.ID, c.ConfirmationURL)
	if err != nil {
		s.Log.Error("store payment failed", "err", err)
		s.statePage(w, http.StatusInternalServerError, "error")
		return
	}
	target := c.ConfirmationURL
	if !stored { // a concurrent request stored its payment first: use that one
		if again, err := s.Store.FlowByID(r.Context(), f.ID); err == nil && again.PayURL != "" {
			target = again.PayURL
		}
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) loadConfirm(w http.ResponseWriter, r *http.Request) (store.Flow, config.App, []byte, bool) {
	tok := r.PathValue("token")
	if !flowIDRe.MatchString(tok) {
		s.notFoundPage(w)
		return store.Flow{}, config.App{}, nil, false
	}
	h := sha(tok)
	f, err := s.Store.FlowByConfirmHash(r.Context(), h)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.Log.Error("load confirm flow failed", "err", err)
		}
		s.notFoundPage(w)
		return f, config.App{}, nil, false
	}
	app, ok := s.Cfg.AppByID(f.AppID)
	if !ok {
		s.notFoundPage(w)
		return f, app, nil, false
	}
	return f, app, h, true
}

func (s *Server) confirmView(w http.ResponseWriter, r *http.Request, f store.Flow, app config.App) {
	tok := r.PathValue("token")
	if f.ExpiresAt <= s.now() {
		s.expiredPage(w)
		return
	}
	switch f.State {
	case store.StateEmailSent:
		s.render(w, http.StatusOK, "confirm", web.Page{
			AppName: app.Name, DeviceLabel: f.DeviceLabel, ByAdmin: f.ByAdmin,
			Time:       time.Unix(f.CreatedAt, 0).In(s.Cfg.TZ).Format("15:04"),
			ConfirmURL: "/c/" + tok + "/confirm", DenyURL: "/c/" + tok + "/deny",
		})
	case store.StateConfirmed:
		s.render(w, http.StatusOK, "confirm_done", web.Page{AppName: app.Name, AppID: app.ID, Code: FormatCode(f.Code)})
	case store.StateClaimed:
		s.statePage(w, http.StatusOK, "used")
	case store.StateDenied:
		s.render(w, http.StatusOK, "denied", web.Page{})
	default:
		s.statePage(w, http.StatusOK, "confirm_failed")
	}
}

// confirmPage shows the consent page. GET never changes any state.
func (s *Server) confirmPage(w http.ResponseWriter, r *http.Request) {
	f, app, _, ok := s.loadConfirm(w, r)
	if !ok {
		return
	}
	s.confirmView(w, r, f, app)
}

func (s *Server) confirmPost(w http.ResponseWriter, r *http.Request) {
	f, app, h, ok := s.loadConfirm(w, r)
	if !ok || !s.formPost(w, r, "web:confirm") {
		return
	}
	nf, err := s.Store.ConfirmRestore(r.Context(), h, app.Product, s.now(), s.GenCode)
	switch {
	case errors.Is(err, store.ErrExpired):
		s.expiredPage(w)
		return
	case errors.Is(err, store.ErrNotFound):
		s.notFoundPage(w)
		return
	case err != nil:
		s.Log.Error("confirm restore failed", "flow", f.ID, "err", err)
		s.statePage(w, http.StatusInternalServerError, "error")
		return
	}
	s.Log.Info("restore confirmed", "flow", nf.ID)
	s.confirmView(w, r, nf, app)
}

func (s *Server) denyPost(w http.ResponseWriter, r *http.Request) {
	f, app, h, ok := s.loadConfirm(w, r)
	if !ok || !s.formPost(w, r, "web:confirm") {
		return
	}
	n, err := s.Store.DenyRestore(r.Context(), h)
	if err != nil {
		s.Log.Error("deny restore failed", "err", err)
		s.statePage(w, http.StatusInternalServerError, "error")
		return
	}
	if n == 0 {
		// Already claimed or closed: show the real state instead of claiming a cancellation.
		if again, err := s.Store.FlowByConfirmHash(r.Context(), h); err == nil {
			f = again
		}
		s.confirmView(w, r, f, app)
		return
	}
	s.render(w, http.StatusOK, "denied", web.Page{})
}

// paidPage is the return page after paying. Besides showing the state it also
// re-reads the payment (at most every 3 s per flow) in case the webhook is late.
func (s *Server) paidPage(w http.ResponseWriter, r *http.Request) {
	id, secret := r.PathValue("id"), r.PathValue("secret")
	if !flowIDRe.MatchString(id) || !flowIDRe.MatchString(secret) || !hmac.Equal([]byte(secret), []byte(s.paidSecret(id))) {
		s.notFoundPage(w)
		return
	}
	f, err := s.Store.FlowByID(r.Context(), id)
	app, appOK := s.Cfg.AppByID(f.AppID)
	if err != nil || f.Kind != store.KindBuy || !appOK {
		s.statePage(w, http.StatusNotFound, "payment_not_found")
		return
	}
	if f.State == store.StateEmailSent && f.PaymentID != "" && f.ExpiresAt > s.now() &&
		s.limiter.AllowIn("paid:flow:"+f.ID, 1, paidPollGap) {
		s.pollPayment(r.Context(), f)
		if again, err := s.Store.FlowByID(r.Context(), id); err == nil {
			f = again
		}
	}
	p := web.Page{AppName: app.Name, AppID: app.ID, PaymentState: "pending", Refresh: true}
	if f.Email != "" {
		p.EmailMasked = mail.Mask(f.Email)
	}
	switch {
	case f.State == store.StateConfirmed || f.State == store.StateClaimed:
		p.PaymentState, p.Refresh = "confirmed", false
		if f.Code != "" && f.CodeExpiresAt > s.now() {
			p.Code = FormatCode(f.Code)
		}
	case f.State == store.StateFailed:
		p.PaymentState, p.Refresh = "failed", false
	case f.ExpiresAt <= s.now():
		s.expiredPage(w)
		return
	case f.State != store.StateEmailSent || f.PaymentID == "":
		s.statePage(w, http.StatusNotFound, "payment_not_found")
		return
	}
	s.render(w, http.StatusOK, "paid", p)
}

func (s *Server) pollPayment(ctx context.Context, f store.Flow) {
	if _, err := s.checkPayment(ctx, f); err != nil {
		var pe providerError
		if errors.As(err, &pe) {
			s.Log.Warn("payment poll failed", "flow", f.ID, "err", pe.error)
		} else {
			s.Log.Error("payment check failed", "flow", f.ID, "err", err)
		}
	}
}

// openPage is the fallback landing page of the legacy /open link.
func (s *Server) openPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "open", web.Page{})
}

// openAppPage is the landing page of /open/<app_id>: the App Link of one app.
func (s *Server) openAppPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.Cfg.AppByID(r.PathValue("app_id")); !ok {
		s.notFoundPage(w)
		return
	}
	s.render(w, http.StatusOK, "open", web.Page{})
}

func (s *Server) assetLinks(w http.ResponseWriter, r *http.Request) {
	type target struct {
		Namespace    string   `json:"namespace"`
		PackageName  string   `json:"package_name"`
		Fingerprints []string `json:"sha256_cert_fingerprints"`
	}
	type entry struct {
		Relation []string `json:"relation"`
		Target   target   `json:"target"`
	}
	out := []entry{}
	for _, a := range s.Cfg.Apps {
		out = append(out, entry{[]string{"delegate_permission/common.handle_all_urls"}, target{"android_app", a.Package, a.SHA256}})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *Server) stylesheet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(web.Stylesheet())
}
