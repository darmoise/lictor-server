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
