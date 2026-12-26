package config

import (
	"strings"
	"testing"
)

func TestLegalLinksValid(t *testing.T) {
	var parts []string
	for i := 0; i < 6; i++ {
		parts = append(parts, "Doc"+string(rune('A'+i))+"|https://example.com/d"+string(rune('a'+i)))
	}
	l, err := ParseLegalLinks(strings.Join(parts, " ; ") + ";;")
	if err != nil || len(l) != 6 || l[0].Name != "DocA" || l[5].URL != "https://example.com/df" {
		t.Fatalf("%v %+v", err, l)
	}
	l, err = ParseLegalLinks("Условия|HTTPS://example.com/terms?x=1#a")
	if err != nil || len(l) != 1 || l[0].Name != "Условия" {
		t.Fatalf("%v %+v", err, l)
	}
	if l, err := ParseLegalLinks("   "); err != nil || l != nil {
		t.Fatalf("%v %v", err, l)
	}
	if _, err := ParseLegalLinks(strings.Repeat("н", 40) + "|https://example.com/"); err != nil {
		t.Fatal(err)
	}
}

func TestLegalLinksInvalid(t *testing.T) {
	seven := strings.TrimSuffix(strings.Repeat("A|https://example.com/x;", 7), ";")
	bad := map[string]string{
		"http":       "A|http://example.com/x",
		"javascript": "A|javascript:alert(1)",
		"data":       "A|data:text/html,x",
		"mailto":     "A|mailto:user@example.com",
		"schemeless": "A|//example.com/x",
		"nohost":     "A|https:///path",
		"userinfo":   "A|https://user:pw@example.com/x",
		"opaque":     "A|https:example.com",
		"seven":      seven,
		"name41":     strings.Repeat("н", 41) + "|https://example.com/",
		"nopipe":     "https://example.com/x",
		"pipeinurl":  "A|https://example.com/a|b",
		"noname":     "|https://example.com/x",
		"quote1":     "A'|https://example.com/x",
		"quote2":     `A"|https://example.com/x`,
		"backslash":  `A|https://example.com/\x`,
		"newline":    "A|https://example.com/x\ny",
		"nlinside":   "A\nB|https://example.com/x",
		"tab":        "A\tB|https://example.com/x",
		"bidi":       "A‮B|https://example.com/x",
		"space":      "A|https://example.com/a b",
		"longurl":    "A|https://example.com/" + strings.Repeat("a", 300),
		"toolong":    strings.Repeat("A|https://example.com/x;", 100),
		"ls":         "A B|https://example.com/x",
	}
	for name, v := range bad {
		l, err := ParseLegalLinks(v)
		if err == nil {
			t.Errorf("%s: %q must be rejected, got %+v", name, v, l)
			continue
		}
		if !strings.Contains(err.Error(), "LICTOR_LEGAL_LINKS") {
			t.Errorf("%s: error must name the variable: %v", name, err)
		}
		if strings.Contains(err.Error(), "example.com/x") {
			t.Errorf("%s: error leaks the value: %v", name, err)
		}
	}
}

func TestSellerInfo(t *testing.T) {
	if v, err := ParseSellerInfo("  Seller Name, Example City  "); err != nil || v != "Seller Name, Example City" {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := ParseSellerInfo(strings.Repeat("я", 200)); err != nil {
		t.Fatal(err)
	}
	if v, err := ParseSellerInfo(""); err != nil || v != "" {
		t.Fatal(v, err)
	}
	for _, bad := range []string{strings.Repeat("я", 201), `a"b`, "a'b", `a\b`, "a;b", "a\nb", "a‮b", "a\tb"} {
		if _, err := ParseSellerInfo(bad); err == nil || !strings.Contains(err.Error(), "LICTOR_SELLER_INFO") {
			t.Errorf("%q must be rejected: %v", bad, err)
		}
	}
}

func TestSupportEmail(t *testing.T) {
	if v, err := ParseSupportEmail(" support@example.com "); err != nil || v != "support@example.com" {
		t.Fatalf("%q %v", v, err)
	}
	if v, err := ParseSupportEmail("first.last+tag@mail.example.org"); err != nil {
		t.Fatalf("%q %v", v, err)
	}
	long := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 190) + ".com"
	for _, bad := range []string{"a@b", "a%0d@example.com", "a@example.com?bcc=x", "a b@example.com", long, "a@example.com,c@example.org", "<a@example.com>", "a@b..com", "юзер@example.com", "a@example.com\nx"} {
		if _, err := ParseSupportEmail(bad); err == nil || !strings.Contains(err.Error(), "LICTOR_SUPPORT_EMAIL") {
			t.Errorf("%q must be rejected: %v", bad, err)
		}
	}
}

func TestLoadLegal(t *testing.T) {
	l, err := LoadLegal(envMap(nil))
	if err != nil || !l.Empty() || len(l.Links) != 0 {
		t.Fatalf("%v %+v", err, l)
	}
	l, err = LoadLegal(envMap(map[string]string{"LICTOR_LEGAL_LINKS": "Terms|https://example.com/terms", "LICTOR_SELLER_INFO": "Seller Name", "LICTOR_SUPPORT_EMAIL": "support@example.com"}))
	if err != nil || l.Empty() || l.Links[0] != (LegalLink{"Terms", "https://example.com/terms"}) || l.SellerInfo != "Seller Name" || l.SupportEmail != "support@example.com" {
		t.Fatalf("%v %+v", err, l)
	}
	_, err = LoadLegal(envMap(map[string]string{"LICTOR_LEGAL_LINKS": "x", "LICTOR_SUPPORT_EMAIL": "bad"}))
	if err == nil || !strings.Contains(err.Error(), "LICTOR_LEGAL_LINKS") || !strings.Contains(err.Error(), "LICTOR_SUPPORT_EMAIL") {
		t.Fatalf("%v", err)
	}
}

func TestLoadIncludesLegal(t *testing.T) {
	c, err := Load(envMap(validEnv()))
	if err != nil || !c.Legal.Empty() {
		t.Fatalf("%v %+v", err, c.Legal)
	}
	e := validEnv()
	e["LICTOR_SUPPORT_EMAIL"] = "support@example.com"
	e["LICTOR_LEGAL_LINKS"] = "Terms|https://example.com/terms"
	c, err = Load(envMap(e))
	if err != nil || c.Legal.SupportEmail != "support@example.com" || len(c.Legal.Links) != 1 {
		t.Fatalf("%v %+v", err, c.Legal)
	}
	e["LICTOR_LEGAL_LINKS"] = "Terms|http://example.com/terms"
	if _, err := Load(envMap(e)); err == nil || !strings.Contains(err.Error(), "LICTOR_LEGAL_LINKS") {
		t.Fatalf("%v", err)
	}
}
