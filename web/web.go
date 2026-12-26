// Package web holds the embedded HTML pages and the stylesheet. All visible
// texts live in templates/*.html; the code only fills data into them.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
)

//go:embed templates/*.html static/style.css
var files embed.FS

// Link is one footer link.
type Link struct {
	Name string
	URL  string
}

// Footer is the optional legal footer shown on every page. The zero value
// renders nothing at all.
type Footer struct {
	Links   []Link
	Seller  string
	Support string
}

// Page is the data passed to every template.
type Page struct {
	AppName      string
	AppID        string // app id of the flow, used for the /open/<app_id> link
	Kind         string // buy | restore
	Email        string
	EmailMasked  string
	Code         string // formatted XXXX-XXXX, may be empty
	DeviceLabel  string
	ByAdmin      bool
	Time         string // HH:MM
	OpenURL      string
	EmailAction  string
	PayAction    string
	ConfirmURL   string
	DenyURL      string
	EditURL      string
	FormError    string // key: email_invalid, email_toomany
	Msg          string // key of flow_state.html
	Refresh      bool
	PaymentState string // pending | confirmed | failed
	Footer       Footer
}

var pages = map[string]*template.Template{}

func init() {
	names := []string{"flow_email", "flow_confirm_email", "flow_sent", "flow_state", "flow_exists",
		"confirm", "confirm_done", "denied", "paid", "open", "notfound"}
	for _, n := range names {
		pages[n] = template.Must(template.ParseFS(files, "templates/layout.html", "templates/"+n+".html"))
	}
}

// Render executes the named page template with data.
func Render(name string, data Page) ([]byte, error) {
	t, ok := pages[name]
	if !ok {
		return nil, fmt.Errorf("unknown page %q", name)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Stylesheet returns the embedded CSS.
func Stylesheet() []byte {
	b, err := files.ReadFile("static/style.css")
	if err != nil {
		panic(err)
	}
	return b
}
