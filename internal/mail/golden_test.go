package mail

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func goldenCases() map[string]map[string]string {
	return map[string]map[string]string{
		"purchase":        {"App": "Example App", "Code": "K7F3-Q9XM"},
		"purchase_nocode": {"App": "Example App"},
		"restore":         {"App": "Example App", "Link": "https://license.example.com/c/abc", "Host": "license.example.com"},
		"issued":          {"App": "Example App"},
	}
}

func TestGoldenMessages(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	for name, data := range goldenCases() {
		tpl := name
		if tpl == "purchase_nocode" {
			tpl = "purchase"
		}
		subj, body, err := Message(tpl, data)
		if err != nil {
			t.Fatal(err)
		}
		got := "Subject: " + subj + "\n---\n" + body
		path := filepath.Join(dir, name+".txt")
		if *update {
			os.MkdirAll(dir, 0o755)
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != got {
			t.Errorf("%s: output differs from the golden file", name)
		}
	}
}
