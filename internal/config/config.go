// Package config reads the server configuration from environment variables.
package config

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Getenv has the signature of os.Getenv, so tests can inject values.
type Getenv func(string) string

const placeholder = "CHANGE_ME"

// Product is a sellable item. Price is normalized to two decimals ("100.00").
type Product struct {
	ID          string
	Price       string
	Currency    string
	Description string
}

// Yookassa holds payment provider settings.
type Yookassa struct {
	ShopID      string
	SecretKey   string
	APIBase     string
	ReceiptMode string // "none" or "basic"
	VatCode     int
}

// SMTP holds mail settings.
type SMTP struct {
	Host string
	Port string
	User string
	Pass string
	From string
	TLS  string // starttls | tls | none
}

// App is a client application served by this server.
type App struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Package string   `json:"package"`
	Product string   `json:"product"`
	SHA256  []string `json:"sha256"`
}

// RuStore holds the optional RuStore import settings.
type RuStore struct {
	KeyID      string
	PrivateKey *rsa.PrivateKey
	APIBase    string
	AppID      string
	ProductMap map[string]string // RuStore item code -> Lictor product id
}

// Enabled reports whether the RuStore import is configured.
func (r RuStore) Enabled() bool { return r.PrivateKey != nil }

// Config is the full server configuration.
type Config struct {
	Addr         string
	DB           string
	SigningKey   ed25519.PrivateKey
	CodeHMACKey  []byte
	Products     map[string]Product
	PublicURL    string // base https URL without trailing slash
	TZ           *time.Location
	Apps         []App
	TokenTTL     time.Duration
	TrustedProxy bool
	RateMult     int
	Yookassa     Yookassa
	SMTP         SMTP
	RuStore      RuStore
	Legal        Legal
	// ReconcileInterval is the period of the payment reconciliation; 0 disables it.
	ReconcileInterval time.Duration
	LogFormat         string // text | json
}

var (
	productIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	appIDRe     = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	fingerprint = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)
	currencyRe  = regexp.MustCompile(`^[A-Z]{3}$`)
	priceRe     = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,2})?$`)
)

// DBPath returns LICTOR_DB (default ./lictor.db).
func DBPath(g Getenv) string { return def(g("LICTOR_DB"), "./lictor.db") }

// Addr returns LICTOR_ADDR (default 127.0.0.1:8080).
func Addr(g Getenv) string { return def(g("LICTOR_ADDR"), "127.0.0.1:8080") }

func def(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return strings.TrimSpace(v)
}

// ParseSigningKey decodes LICTOR_SIGNING_KEY: standard base64 of a 32-byte seed.
func ParseSigningKey(s string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("LICTOR_SIGNING_KEY must be standard base64 of a 32-byte seed (generate with: lictor keygen)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParseProducts parses "id:price:currency:description;...".
func ParseProducts(s string) (map[string]Product, error) {
	out := map[string]Product{}
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, ":", 4)
		if len(parts) != 4 {
			return nil, fmt.Errorf("LICTOR_PRODUCTS: item %q must look like id:price:currency:description", item)
		}
		id, price, cur, desc := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.ToUpper(strings.TrimSpace(parts[2])), strings.TrimSpace(parts[3])
		if !productIDRe.MatchString(id) {
			return nil, fmt.Errorf("LICTOR_PRODUCTS: invalid product id %q", id)
		}
		if !priceRe.MatchString(price) {
			return nil, fmt.Errorf("LICTOR_PRODUCTS: invalid price %q for product %q", price, id)
		}
		if !currencyRe.MatchString(cur) || desc == "" {
			return nil, fmt.Errorf("LICTOR_PRODUCTS: product %q needs a 3-letter currency (A-Z) and a description", id)
		}
		minor, _ := ParseAmount(price)
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("LICTOR_PRODUCTS: duplicate product id %q", id)
		}
		out[id] = Product{ID: id, Price: FormatAmount(minor), Currency: cur, Description: desc}
	}
	if len(out) == 0 {
		return nil, errors.New("LICTOR_PRODUCTS must define at least one product")
	}
	return out, nil
}

// ParsePublicURL validates LICTOR_PUBLIC_URL: an https base URL without a path.
func ParsePublicURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return "", errors.New("LICTOR_PUBLIC_URL must be a base https URL such as https://license.example.com (no path, query or fragment)")
	}
	return OriginOf(u), nil
}

// OriginOf returns the normalized origin (scheme://host[:port]) of u: lower-case
// host and no default port (:443 for https, :80 for http).
func OriginOf(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		host += ":" + port
	}
	return scheme + "://" + host
}

// ParseApps parses and validates the LICTOR_APPS JSON array against the products.
func ParseApps(raw string, products map[string]Product) ([]App, error) {
	var apps []App
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&apps); err != nil {
		return nil, fmt.Errorf("LICTOR_APPS must be a JSON array of apps: %v", err)
	}
	if len(apps) == 0 {
		return nil, errors.New("LICTOR_APPS must contain at least one app")
	}
	ids, prods := map[string]bool{}, map[string]bool{}
	for i := range apps {
		a := &apps[i]
		if !appIDRe.MatchString(a.ID) {
			return nil, fmt.Errorf("LICTOR_APPS: invalid app id %q", a.ID)
		}
		if strings.TrimSpace(a.Name) == "" || strings.ContainsAny(a.Name, "'\r\n") || strings.TrimSpace(a.Package) == "" {
			return nil, fmt.Errorf("LICTOR_APPS: app %q needs a name (without quotes or line breaks) and a package", a.ID)
		}
		if _, ok := products[a.Product]; !ok {
			return nil, fmt.Errorf("LICTOR_APPS: app %q uses unknown product %q", a.ID, a.Product)
		}
		if ids[a.ID] {
			return nil, fmt.Errorf("LICTOR_APPS: duplicate app id %q", a.ID)
		}
		if prods[a.Product] {
			return nil, fmt.Errorf("LICTOR_APPS: product %q is used by more than one app", a.Product)
		}
		ids[a.ID], prods[a.Product] = true, true
		if len(a.SHA256) == 0 {
			return nil, fmt.Errorf("LICTOR_APPS: app %q needs at least one sha256 certificate fingerprint", a.ID)
		}
		for j, f := range a.SHA256 {
			f = strings.ToUpper(strings.TrimSpace(f))
			if !fingerprint.MatchString(f) {
				return nil, fmt.Errorf("LICTOR_APPS: app %q has a malformed sha256 fingerprint (expected AA:BB:...:FF, 32 bytes)", a.ID)
			}
			a.SHA256[j] = f
		}
	}
	return apps, nil
}

// AppByID returns the app with the given id.
func (c *Config) AppByID(id string) (App, bool) {
	for _, a := range c.Apps {
		if a.ID == id {
			return a, true
		}
	}
	return App{}, false
}

// ParseAmount converts a decimal string such as "100" or "100.00" to minor units.
func ParseAmount(s string) (int64, bool) {
	if !priceRe.MatchString(s) {
		return 0, false
	}
	whole, frac, _ := strings.Cut(s, ".")
	for len(frac) < 2 {
		frac += "0"
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return 0, false
	}
	f, _ := strconv.ParseInt(frac, 10, 64)
	return w*100 + f, true
}

// FormatAmount renders minor units as "100.00".
func FormatAmount(minor int64) string {
	return fmt.Sprintf("%d.%02d", minor/100, minor%100)
}

// ParseSMTP reads and validates only the SMTP_* variables.
func ParseSMTP(g Getenv) (SMTP, error) {
	var missing []string
	s := SMTP{
		Host: strings.TrimSpace(g("SMTP_HOST")),
		Port: strings.TrimSpace(g("SMTP_PORT")),
		User: g("SMTP_USER"),
		Pass: g("SMTP_PASS"),
		From: strings.TrimSpace(g("SMTP_FROM")),
		TLS:  strings.ToLower(def(g("SMTP_TLS"), "starttls")),
	}
	for _, kv := range [][2]string{{"SMTP_HOST", s.Host}, {"SMTP_PORT", s.Port}, {"SMTP_FROM", s.From}} {
		if kv[1] == "" || kv[1] == placeholder {
			missing = append(missing, kv[0])
		}
	}
	if len(missing) > 0 {
		return s, fmt.Errorf("missing or placeholder values: %s", strings.Join(missing, ", "))
	}
	if s.Pass == placeholder {
		return s, errors.New("SMTP_PASS still has the placeholder value")
	}
	if _, err := strconv.ParseUint(s.Port, 10, 16); err != nil {
		return s, errors.New("SMTP_PORT must be a port number")
	}
	switch s.TLS {
	case "starttls", "tls", "none":
	default:
		return s, errors.New("SMTP_TLS must be starttls, tls or none")
	}
	if s.User != "" && s.TLS == "none" {
		return s, errors.New("SMTP_USER requires SMTP_TLS=starttls or tls (credentials must not be sent in clear text)")
	}
	return s, nil
}

// Load reads and fully validates the configuration needed by `serve`.
func Load(g Getenv) (*Config, error) {
	c := &Config{
		Addr:         Addr(g),
		DB:           DBPath(g),
		TrustedProxy: strings.EqualFold(strings.TrimSpace(g("LICTOR_TRUSTED_PROXY")), "true"),
		RateMult:     1,
		TokenTTL:     30 * 24 * time.Hour,

		ReconcileInterval: time.Minute,
		LogFormat:         "text",
	}
	var problems []string
	var missing []string
	need := func(key string) string {
		v := strings.TrimSpace(g(key))
		if v == "" || v == placeholder {
			missing = append(missing, key)
			return ""
		}
		return v
	}

	if v := need("LICTOR_SIGNING_KEY"); v != "" {
		k, err := ParseSigningKey(v)
		if err != nil {
			problems = append(problems, err.Error())
		}
		c.SigningKey = k
	}
	if v := need("LICTOR_CODE_HMAC_KEY"); v != "" {
		if len(v) < 16 {
			problems = append(problems, "LICTOR_CODE_HMAC_KEY must be at least 16 characters")
		}
		c.CodeHMACKey = []byte(v)
	}
	if v := need("LICTOR_PRODUCTS"); v != "" {
		p, err := ParseProducts(v)
		if err != nil {
			problems = append(problems, err.Error())
		}
		c.Products = p
	}
	c.Yookassa = Yookassa{
		ShopID:      need("YOOKASSA_SHOP_ID"),
		SecretKey:   need("YOOKASSA_SECRET_KEY"),
		APIBase:     strings.TrimRight(def(g("YOOKASSA_API_BASE"), "https://api.yookassa.ru"), "/"),
		ReceiptMode: strings.ToLower(def(g("YOOKASSA_RECEIPT_MODE"), "none")),
	}
	switch c.Yookassa.ReceiptMode {
	case "none":
	case "basic":
		n, err := strconv.Atoi(strings.TrimSpace(g("YOOKASSA_VAT_CODE")))
		if err != nil || n < 1 || n > 6 {
			problems = append(problems, "YOOKASSA_VAT_CODE (1..6) is required when YOOKASSA_RECEIPT_MODE=basic")
		}
		c.Yookassa.VatCode = n
	default:
		problems = append(problems, "YOOKASSA_RECEIPT_MODE must be none or basic")
	}

	if v := need("LICTOR_PUBLIC_URL"); v != "" {
		u, err := ParsePublicURL(v)
		if err != nil {
			problems = append(problems, err.Error())
		}
		c.PublicURL = u
	}
	c.TZ = time.UTC
	if v := strings.TrimSpace(g("LICTOR_TZ")); v != "" {
		loc, err := time.LoadLocation(v)
		if err != nil {
			problems = append(problems, "LICTOR_TZ must be an IANA time zone such as Europe/Berlin")
		} else {
			c.TZ = loc
		}
	}
	if v := need("LICTOR_APPS"); v != "" && c.Products != nil {
		a, err := ParseApps(v, c.Products)
		if err != nil {
			problems = append(problems, err.Error())
		}
		c.Apps = a
	}

	smtpCfg, err := ParseSMTP(g)
	if err != nil {
		// Missing SMTP keys are reported together with the other missing keys.
		if strings.HasPrefix(err.Error(), "missing or placeholder values: ") {
			missing = append(missing, strings.Split(strings.TrimPrefix(err.Error(), "missing or placeholder values: "), ", ")...)
		} else {
			problems = append(problems, err.Error())
		}
	}
	c.SMTP = smtpCfg

	if v := strings.TrimSpace(g("LICTOR_TOKEN_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Hour {
			problems = append(problems, "LICTOR_TOKEN_TTL must be a Go duration of at least 1h (for example 720h)")
		} else {
			c.TokenTTL = d
		}
	}
	if v := strings.ToLower(strings.TrimSpace(g("LICTOR_LOG_FORMAT"))); v != "" {
		if v != "text" && v != "json" {
			problems = append(problems, "LICTOR_LOG_FORMAT must be text or json")
		} else {
			c.LogFormat = v
		}
	}
	if v := strings.TrimSpace(g("LICTOR_RECONCILE_INTERVAL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || (d != 0 && (d < 10*time.Second || d > time.Hour)) {
			problems = append(problems, "LICTOR_RECONCILE_INTERVAL must be 0 or a Go duration between 10s and 1h")
		} else {
			c.ReconcileInterval = d
		}
	}
	if v := strings.TrimSpace(g("LICTOR_RATE_MULT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			problems = append(problems, "LICTOR_RATE_MULT must be an integer between 1 and 1000")
		} else {
			c.RateMult = n
		}
	}
	legal, err := LoadLegal(g)
	if err != nil {
		problems = append(problems, err.Error())
	}
	c.Legal = legal
	rs, err := loadRuStore(g, c.Products)
	if err != nil {
		problems = append(problems, err.Error())
	}
	c.RuStore = rs

	if len(missing) > 0 {
		sort.Strings(missing)
		problems = append([]string{"missing or placeholder (CHANGE_ME) values: " + strings.Join(missing, ", ")}, problems...)
	}
	if len(problems) > 0 {
		return nil, errors.New("invalid configuration: " + strings.Join(problems, "; "))
	}
	return c, nil
}

func loadRuStore(g Getenv, products map[string]Product) (RuStore, error) {
	r := RuStore{
		KeyID:   strings.TrimSpace(g("RUSTORE_KEY_ID")),
		APIBase: strings.TrimRight(def(g("RUSTORE_API_BASE"), "https://public-api.rustore.ru"), "/"),
		AppID:   strings.TrimSpace(g("RUSTORE_APP_ID")),
	}
	keyRaw := strings.TrimSpace(g("RUSTORE_PRIVATE_KEY"))
	mapRaw := strings.TrimSpace(g("RUSTORE_PRODUCT_MAP"))
	if r.KeyID == "" && keyRaw == "" && mapRaw == "" {
		return r, nil // provider disabled
	}
	if r.KeyID == "" || keyRaw == "" || mapRaw == "" {
		return r, errors.New("RUSTORE_KEY_ID, RUSTORE_PRIVATE_KEY and RUSTORE_PRODUCT_MAP must be set together")
	}
	key, err := ParseRSAKey(keyRaw)
	if err != nil {
		return r, fmt.Errorf("RUSTORE_PRIVATE_KEY: %w", err)
	}
	r.PrivateKey = key
	r.ProductMap = map[string]string{}
	for _, item := range strings.Split(mapRaw, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k, v, ok := strings.Cut(item, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return r, fmt.Errorf("RUSTORE_PRODUCT_MAP: item %q must look like rustore_item_code:product", item)
		}
		if _, known := products[v]; !known && products != nil {
			return r, fmt.Errorf("RUSTORE_PRODUCT_MAP: unknown product %q", v)
		}
		r.ProductMap[k] = v
	}
	return r, nil
}

// ParseRSAKey accepts a PEM block or the bare base64 PKCS#8 (or PKCS#1) DER
// string that the RuStore console issues.
func ParseRSAKey(s string) (*rsa.PrivateKey, error) {
	s = strings.ReplaceAll(s, `\n`, "\n")
	var der []byte
	if blk, _ := pem.Decode([]byte(s)); blk != nil {
		der = blk.Bytes
	} else {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			return nil, errors.New("not a PEM block or base64 DER")
		}
		der = b
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("not an RSA key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("cannot parse RSA private key")
}
