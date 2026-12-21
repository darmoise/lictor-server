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
