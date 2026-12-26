package mail

import (
	"bytes"
	"embed"
	"fmt"
	"strings"
	"text/template"
)

//go:embed templates/*.txt
var templateFS embed.FS

var tmpl = template.Must(template.ParseFS(templateFS, "templates/*.txt"))

// Message renders the named template (purchase, restore, issued). The first
// line of every template is "Subject: ..."; the rest is the plain-text body.
func Message(name string, data any) (subject, body string, err error) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name+".txt", data); err != nil {
		return "", "", fmt.Errorf("mail template %q: %w", name, err)
	}
	line, rest, _ := strings.Cut(buf.String(), "\n")
	subject, ok := strings.CutPrefix(line, "Subject: ")
	if !ok {
		return "", "", fmt.Errorf("mail template %q has no Subject line", name)
	}
	return strings.TrimSpace(subject), strings.TrimSpace(rest) + "\n", nil
}

// WithContact returns a copy of data with the support address and the seller
// line added (only the non-empty ones). The templates print them after a "--"
// separator; with both empty the message is unchanged.
func WithContact(data map[string]string, support, seller string) map[string]string {
	out := make(map[string]string, len(data)+2)
	for k, v := range data {
		out[k] = v
	}
	if support != "" {
		out["Support"] = support
	}
	if seller != "" {
		out["Seller"] = seller
	}
	return out
}
