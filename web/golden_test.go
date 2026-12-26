package web

import (
	"flag"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

// goldenPage is the fixed input of the golden pages: every field is set so
// that all template branches that depend on it are exercised.
func goldenPage() Page {
	return Page{AppName: "Example App", Kind: "buy", Email: "user@example.com", EmailMasked: "u***@example.com",
		Code: "K7F3-Q9XM", DeviceLabel: "Phone", Time: "12:34", OpenURL: "https://license.example.com/open",
		EmailAction: "/f/x/email", PayAction: "/f/x/pay", ConfirmURL: "/c/x", DenyURL: "/c/x/deny", EditURL: "/f/x?edit=1",
		FormError: "email_invalid", PaymentState: "confirmed"}
}

// goldenCases returns file name -> rendered page for every page and message.
func goldenCases(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	names := make([]string, 0, len(pages))
	for n := range pages {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := goldenPage()
		if n == "flow_state" {
			continue
		}
		b, err := Render(n, p)
		if err != nil {
			t.Fatal(err)
		}
		out[n+".html"] = b
		for _, st := range []string{"pending", "failed"} {
			if n != "paid" {
				continue
			}
			p.PaymentState = st
			b, err := Render(n, p)
			if err != nil {
				t.Fatal(err)
			}
			out[n+"_"+st+".html"] = b
		}
	}
	for _, k := range append([]string{""}, msgKeys...) {
		p := goldenPage()
		p.Msg = k
		b, err := Render("flow_state", p)
		if err != nil {
			t.Fatal(err)
		}
		out["flow_state_"+k+".html"] = b
	}
	p := goldenPage()
	p.Refresh = true
	p.PaymentState = "pending"
	b, err := Render("paid", p)
	if err != nil {
		t.Fatal(err)
	}
	out["paid_refresh.html"] = b
	return out
}

func TestGoldenPages(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	cases := goldenCases(t)
	if *update {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, b := range cases {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	for name, b := range cases {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if string(want) != string(b) {
			t.Errorf("%s: output differs from the golden file", name)
		}
	}
}
