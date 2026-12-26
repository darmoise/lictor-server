package web

import (
	"strings"
	"testing"
)

var msgKeys = []string{"expired", "toomany", "forbidden", "badform", "open", "closed", "processed", "confirm_failed", "used", "pay_create_failed", "payment_not_found", "error"}

func TestAllPagesRender(t *testing.T) {
	for name := range pages {
		out, err := Render(name, Page{AppName: "Example App", Kind: "buy", Email: "user@example.com", PaymentState: "confirmed",
			Code: "K7F3-Q9XM", OpenURL: "https://license.example.com/open", EditURL: "/f/x?edit=1", FormError: "email_invalid"})
		if err != nil || !strings.Contains(string(out), `<html lang="ru">`) || !strings.Contains(string(out), "<title>") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, k := range msgKeys {
		out, err := Render("flow_state", Page{Msg: k, OpenURL: "/open"})
		if err != nil || !strings.Contains(string(out), `data-msg="`+k+`"`) {
			t.Errorf("flow_state %s: %v", k, err)
		}
	}
}

func TestNoExternalResources(t *testing.T) {
	script := "<scr" + "ipt"
	for name := range pages {
		out, _ := Render(name, Page{Kind: "restore"})
		s := string(out)
		if strings.Contains(s, script) || strings.Contains(s, "http://") || strings.Contains(s, "https://") {
			t.Errorf("%s references scripts or external hosts", name)
		}
	}
	css := string(Stylesheet())
	if strings.Contains(css, "url(") || strings.Contains(css, "@import") {
		t.Error("stylesheet must not load resources")
	}
}

func TestUserValuesAreEscaped(t *testing.T) {
	evil := "<" + "b onmouseover=x>\"'&"
	for _, name := range []string{"flow_email", "flow_confirm_email", "confirm", "confirm_done", "paid"} {
		out, err := Render(name, Page{AppName: evil, Email: evil, DeviceLabel: evil, Code: evil, EmailMasked: evil, PaymentState: "confirmed", Kind: "buy"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "<b onmouseover") {
			t.Errorf("%s: unescaped user value", name)
		}
	}
}

func testFooter() Footer {
	return Footer{
		Links:   []Link{{Name: "Terms", URL: "https://example.com/terms"}, {Name: "Privacy", URL: "https://example.com/privacy"}},
		Seller:  "Seller Name",
		Support: "support@example.com",
	}
}

func TestFooterOnEveryPage(t *testing.T) {
	for name := range pages {
		p := goldenPage()
		p.Footer = testFooter()
		out, err := Render(name, p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		for _, want := range []string{"<footer data-footer>", `href="https://example.com/terms"`, `href="https://example.com/privacy"`,
			`rel="noopener noreferrer"`, `target="_blank"`, `href="mailto:support@example.com"`, "Продавец: Seller Name", "Поддержка: "} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: footer lacks %q", name, want)
			}
		}
		if strings.Index(s, "</main>") > strings.Index(s, "<footer") {
			t.Errorf("%s: footer must follow main", name)
		}
	}
}

func TestFooterPartsAreOptional(t *testing.T) {
	p := goldenPage()
	p.Footer = Footer{Seller: "Seller Name"}
	out, _ := Render("open", p)
	s := string(out)
	if !strings.Contains(s, "Продавец: Seller Name") || strings.Contains(s, "mailto:") || strings.Contains(s, `target="_blank"`) {
		t.Fatal(s)
	}
}

func TestFooterEmptyKeepsOutput(t *testing.T) {
	// goldenCases renders with an empty Footer; TestGoldenPages compares the
	// bytes, so here it is enough to check that no footer markup appears.
	for name, b := range goldenCases(t) {
		if strings.Contains(string(b), "footer") {
			t.Errorf("%s: unexpected footer", name)
		}
	}
}

func TestFooterEscaping(t *testing.T) {
	evil := "<" + "b onmouseover=x>\"'&"
	p := Page{Footer: Footer{Links: []Link{{Name: evil, URL: "https://example.com/a?x=1&y=\"2"}}, Seller: evil, Support: "a@example.com"}}
	out, err := Render("open", p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "<b onmouseover") || strings.Contains(s, "y=\"2") {
		t.Fatalf("unescaped footer value: %s", s)
	}
	p.Footer.Links[0].URL = "javascript:alert(1)"
	out, _ = Render("open", p)
	if strings.Contains(string(out), `href="javascript:`) {
		t.Fatal("html/template must neutralize a javascript: URL")
	}
}

func TestNoExternalResourcesWithFooter(t *testing.T) {
	script := "<scr" + "ipt"
	f := Footer{Links: []Link{{Name: "Terms", URL: "/terms"}}, Seller: "Seller Name", Support: "support@example.com"}
	for name := range pages {
		out, _ := Render(name, Page{Kind: "restore", Footer: f})
		s := string(out)
		if strings.Contains(s, script) || strings.Contains(s, "http://") || strings.Contains(s, "https://") || strings.Contains(s, "<img") || strings.Contains(s, "<iframe") {
			t.Errorf("%s references scripts or external resources", name)
		}
	}
}
