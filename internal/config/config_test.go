package config

import (
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) Getenv { return func(k string) string { return m[k] } }

var fp = strings.TrimSuffix(strings.Repeat("AA:", 32), ":")

var appsJSON = `[{"id":"app1","name":"Example App","package":"com.example.app","product":"premium","sha256":["` + fp + `"]}]`

func validEnv() map[string]string {
	return map[string]string{
		"LICTOR_SIGNING_KEY": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "LICTOR_CODE_HMAC_KEY": "0123456789abcdef0123",
		"LICTOR_PRODUCTS": "premium:100.00:RUB:Premium license", "YOOKASSA_SHOP_ID": "1", "YOOKASSA_SECRET_KEY": "s",
		"LICTOR_PUBLIC_URL": "https://license.example.com", "LICTOR_APPS": appsJSON, "SMTP_HOST": "smtp.example.com", "SMTP_PORT": "587", "SMTP_FROM": "noreply@example.com",
	}
}

func TestLoadValid(t *testing.T) {
	c, err := Load(envMap(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:8080" || c.TrustedProxy || c.Products["premium"].Price != "100.00" || c.SMTP.TLS != "starttls" || c.RuStore.Enabled() {
		t.Fatalf("%+v", c)
	}
}

func TestLoadMissingAndPlaceholder(t *testing.T) {
	e := validEnv()
	e["YOOKASSA_SECRET_KEY"] = "CHANGE_ME"
	delete(e, "SMTP_HOST")
	delete(e, "LICTOR_SIGNING_KEY")
	_, err := Load(envMap(e))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, k := range []string{"YOOKASSA_SECRET_KEY", "SMTP_HOST", "LICTOR_SIGNING_KEY"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error must name %s: %v", k, err)
		}
	}
	if _, err := Load(envMap(nil)); err == nil {
		t.Fatal("empty env must fail")
	}
}

func TestLoadReceiptModeNeedsVat(t *testing.T) {
	e := validEnv()
	e["YOOKASSA_RECEIPT_MODE"] = "basic"
	if _, err := Load(envMap(e)); err == nil || !strings.Contains(err.Error(), "YOOKASSA_VAT_CODE") {
		t.Fatalf("%v", err)
	}
	e["YOOKASSA_VAT_CODE"] = "4"
	c, err := Load(envMap(e))
	if err != nil || c.Yookassa.VatCode != 4 {
		t.Fatal(err)
	}
}

func TestSigningKeyFormat(t *testing.T) {
	for _, bad := range []string{"", "not base64!", "AAECAwQ=", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"} {
		if _, err := ParseSigningKey(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestProducts(t *testing.T) {
	p, err := ParseProducts("a:5:RUB:Plain; b:1.5:usd:Two: colons")
	if err != nil || p["a"].Price != "5.00" || p["b"].Price != "1.50" || p["b"].Currency != "USD" || p["b"].Description != "Two: colons" {
		t.Fatalf("%v %+v", err, p)
	}
	for _, bad := range []string{"", "a:x:RUB:d", "a:1:RU:d", "a:1:R1B:d", "a:1:R-B:d", "a:1:\u0420\u0423\u0411:d", "a:1:RUB", "bad id:1:RUB:d", "a:1:RUB:d;a:2:RUB:e"} {
		if _, err := ParseProducts(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestRuStorePartialConfig(t *testing.T) {
	e := validEnv()
	e["RUSTORE_KEY_ID"] = "1"
	if _, err := Load(envMap(e)); err == nil || !strings.Contains(err.Error(), "RUSTORE") {
		t.Fatalf("%v", err)
	}
}

func TestConfigApps(t *testing.T) {
	load := func(mod func(map[string]string)) error {
		e := validEnv()
		mod(e)
		_, err := Load(envMap(e))
		return err
	}
	cases := map[string]func(map[string]string){
		"invalid json":       func(e map[string]string) { e["LICTOR_APPS"] = "not json" },
		"unknown field":      func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, `"id"`, `"idd"`, 1) },
		"unknown product":    func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, `"premium"`, `"nope"`, 1) },
		"bad app id":         func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, `"app1"`, `"App 1"`, 1) },
		"quote in name":      func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, `Example App`, `Bob's App`, 1) },
		"bad fingerprint":    func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, fp, "AA:BB", 1) },
		"no fingerprint":     func(e map[string]string) { e["LICTOR_APPS"] = strings.Replace(appsJSON, `"`+fp+`"`, ``, 1) },
		"empty list":         func(e map[string]string) { e["LICTOR_APPS"] = "[]" },
		"missing apps":       func(e map[string]string) { delete(e, "LICTOR_APPS") },
		"missing public url": func(e map[string]string) { delete(e, "LICTOR_PUBLIC_URL") },
		"http public url":    func(e map[string]string) { e["LICTOR_PUBLIC_URL"] = "http://license.example.com" },
		"public url path":    func(e map[string]string) { e["LICTOR_PUBLIC_URL"] = "https://example.com/lictor" },
		"bad tz":             func(e map[string]string) { e["LICTOR_TZ"] = "Mars/Base" },
		"duplicate id": func(e map[string]string) {
			one := strings.TrimSuffix(strings.TrimPrefix(appsJSON, "["), "]")
			e["LICTOR_PRODUCTS"] += ";second:5:RUB:Second"
			e["LICTOR_APPS"] = "[" + one + "," + strings.Replace(one, `"product":"premium"`, `"product":"second"`, 1) + "]"
		},
		"duplicate product": func(e map[string]string) {
			one := strings.TrimSuffix(strings.TrimPrefix(appsJSON, "["), "]")
			e["LICTOR_APPS"] = "[" + one + "," + strings.Replace(one, `"app1"`, `"app2"`, 1) + "]"
		},
	}
	for name, mod := range cases {
		if err := load(mod); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	e := validEnv()
	e["LICTOR_TZ"] = "Europe/Berlin"
	e["LICTOR_PUBLIC_URL"] = "https://license.example.com/"
	c, err := Load(envMap(e))
	if err != nil || c.PublicURL != "https://license.example.com" || c.TZ.String() != "Europe/Berlin" || len(c.Apps) != 1 || c.Apps[0].Package != "com.example.app" {
		t.Fatalf("%v %+v", err, c)
	}
	if _, ok := c.AppByID("app1"); !ok {
		t.Fatal("AppByID")
	}
	// YOOKASSA_RETURN_URL is not needed any more.
	if _, err := Load(envMap(validEnv())); err != nil {
		t.Fatalf("YOOKASSA_RETURN_URL must not be required: %v", err)
	}
}

func TestPublicURLNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"https://License.Example.COM":      "https://license.example.com",
		"https://license.example.com:443/": "https://license.example.com",
		"https://license.example.com:8443": "https://license.example.com:8443",
		" https://license.example.com/ ":   "https://license.example.com",
	} {
		if got, err := ParsePublicURL(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"https://license.example.com/#frag", "https://license.example.com#x", "https://license.example.com?x=1", "https://license.example.com/app", "http://license.example.com", "license.example.com"} {
		if _, err := ParsePublicURL(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestReconcileInterval(t *testing.T) {
	c, err := Load(envMap(validEnv()))
	if err != nil || c.ReconcileInterval != time.Minute {
		t.Fatalf("default: %v %v", c, err)
	}
	for v, want := range map[string]time.Duration{"10s": 10 * time.Second, "1h": time.Hour, "0": 0, "0s": 0, "90s": 90 * time.Second} {
		e := validEnv()
		e["LICTOR_RECONCILE_INTERVAL"] = v
		c, err := Load(envMap(e))
		if err != nil || c.ReconcileInterval != want {
			t.Errorf("%q: %v %v", v, c, err)
		}
	}
	for _, v := range []string{"5s", "2h", "abc", "-1s", "61m"} {
		e := validEnv()
		e["LICTOR_RECONCILE_INTERVAL"] = v
		if _, err := Load(envMap(e)); err == nil || !strings.Contains(err.Error(), "LICTOR_RECONCILE_INTERVAL must be 0 or a Go duration between 10s and 1h") {
			t.Errorf("%q must be rejected: %v", v, err)
		}
	}
}

func TestLogFormat(t *testing.T) {
	for v, want := range map[string]string{"": "text", "text": "text", "json": "json", "JSON": "json", " Json ": "json"} {
		e := validEnv()
		if v != "" {
			e["LICTOR_LOG_FORMAT"] = v
		}
		c, err := Load(envMap(e))
		if err != nil || c.LogFormat != want {
			t.Errorf("%q: %v %v", v, c, err)
		}
	}
	e := validEnv()
	e["LICTOR_LOG_FORMAT"] = "yaml"
	if _, err := Load(envMap(e)); err == nil || !strings.Contains(err.Error(), "LICTOR_LOG_FORMAT must be text or json") {
		t.Fatalf("%v", err)
	}
}
