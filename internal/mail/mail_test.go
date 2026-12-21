package mail

import (
	"mime"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestMask(t *testing.T) {
	if got := Mask("user@example.com"); got != "u***@example.com" {
		t.Fatal(got)
	}
	if Mask("nonsense") != "***" {
		t.Fatal("no @ must be fully masked")
	}
}

func TestMessageTemplates(t *testing.T) {
	sub, withCode, err := Message("purchase", map[string]string{"App": "Example App", "Code": "K7F3-Q9XM"})
	if err != nil || sub == "" || strings.Contains(sub, "\n") || !strings.Contains(withCode, "K7F3-Q9XM") || !strings.Contains(withCode, "Example App") {
		t.Fatalf("%v %q %q", err, sub, withCode)
	}
	_, noCode, _ := Message("purchase", map[string]string{"App": "Example App"})
	if strings.Contains(noCode, "K7F3") || len(noCode) >= len(withCode) || noCode == "" {
		t.Fatalf("purchase mail without a code must omit the code sentence: %q", noCode)
	}
	sub, body, err := Message("restore", map[string]string{"App": "Example App", "Link": "https://license.example.com/c/abc", "Host": "license.example.com"})
	if err != nil || sub == "" || !strings.Contains(body, "https://license.example.com/c/abc") || !strings.Contains(body, "license.example.com") || strings.Contains(body, "K7F3") {
		t.Fatalf("%v %q", err, body)
	}
	if _, body, err := Message("issued", map[string]string{"App": "Example App"}); err != nil || !strings.Contains(body, "Example App") {
		t.Fatalf("%v %q", err, body)
	}
	if _, _, err := Message("missing", nil); err == nil {
		t.Fatal("unknown template must fail")
	}
}

func TestMailSubject(t *testing.T) {
	wantSubject, _, _ := Message("purchase", map[string]string{"App": "x"})
	msg := buildMessage("Lictor <noreply@example.com>", "user@example.com", wantSubject, "body\n", time.Unix(1700000000, 0))
	var subject string
	for _, l := range strings.Split(msg, "\r\n") {
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subject = v
		}
	}
	for _, r := range subject {
		if r > 127 {
			t.Fatalf("subject must be ASCII: %q", subject)
		}
	}
	if !strings.HasPrefix(subject, "=?utf-8?b?") {
		t.Fatalf("subject must be B-encoded: %q", subject)
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(subject)
	if err != nil || dec != wantSubject {
		t.Fatalf("%v %q", err, dec)
	}
}

func TestMailMessageID(t *testing.T) {
	re := regexp.MustCompile(`^<[0-9a-f]{32}@example\.com>$`)
	for _, from := range []string{"noreply@example.com", "Lictor <noreply@example.com>"} {
		msg := buildMessage(from, "user@example.com", "x", "y", time.Now())
		var id string
		for _, l := range strings.Split(msg, "\r\n") {
			if v, ok := strings.CutPrefix(l, "Message-ID: "); ok {
				id = v
			}
		}
		if !re.MatchString(id) {
			t.Fatalf("from %q: bad Message-ID %q", from, id)
		}
	}
}
