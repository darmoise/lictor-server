package api

import "net/http"

// offerCacheControl lets browsers and proxies reuse an offer for five minutes.
const offerCacheControl = "public, max-age=300"

// offer returns the price of the app's product for the buy button. The price
// is informative: the payment amount is always taken from the configuration.
func (s *Server) offer(w http.ResponseWriter, r *http.Request) {
	if !s.allow("offer:ip:"+s.limitIP(r), limOfferIP) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	app, ok := s.Cfg.AppByID(r.URL.Query().Get("app_id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "unknown_app", "unknown app_id")
		return
	}
	p, ok := s.Cfg.Products[app.Product]
	if !ok {
		s.Log.Error("offer: app product is missing", "app", app.ID)
		writeErr(w, http.StatusInternalServerError, "internal_error", "product not configured")
		return
	}
	writeJSONCached(w, http.StatusOK, offerCacheControl, map[string]string{
		"product_id": p.ID, "price": p.Price, "currency": p.Currency, "description": p.Description,
	})
}
