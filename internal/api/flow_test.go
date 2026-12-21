package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/config"
	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

func TestRestoreFlowEndToEnd(t *testing.T) {
	h := newHarness(t, opts{})
	lid := h.addLicense("user@example.com", 3)
	flowID, verifier, link := h.restoreLink("User@Example.com")
	if link == "" {
		t.Fatal("restore mail missing")
	}
	m := h.lastMail()
	if m.To != "user@example.com" || codeRe.FindString(m.Body) != "" || !strings.Contains(m.Body, "license.example.com") {
		t.Fatalf("restore mail must carry the link and no code: %+v", m)
	}
	// The link alone changes nothing.
	d := dev(1)
	if code, body := h.get(link); code != 200 || !strings.Contains(body, `data-action="confirm"`) {
		t.Fatalf("consent page: %d %s", code, body)
	}
	if c, b := h.claim(verifier, d); c != 200 || b["status"] != "pending" {
		t.Fatalf("claim before confirm: %d %v", c, b)
	}
	code, body, _ := h.form(link+"/confirm", nil, nil)
	if code != 200 || !strings.Contains(body, `data-page="confirm_done"`) || codeRe.FindString(body) == "" {
		t.Fatalf("confirm: %d %s", code, body)
	}
	// Pressing again shows the same page and the same code.
	_, body2, _ := h.form(link+"/confirm", nil, nil)
	if codeRe.FindString(body2) != codeRe.FindString(body) {
		t.Fatal("confirm must be idempotent")
	}
	c, b := h.claim(verifier, d)
	if c != 200 || b["status"] != "ok" || b["license"].(map[string]any)["id"] != lid {
		t.Fatalf("claim: %d %v", c, b)
	}
	if p, err := token.Verify(h.pub, b["token"].(string)); err != nil || token.Validate(p, "premium", d.b64(), h.now) != nil {
		t.Fatalf("token: %v", err)
	}
	// After the claim the code is gone.
	if _, body := h.get("/f/" + flowID); !strings.Contains(body, `data-msg="open"`) {
		t.Fatalf("flow page after claim: %s", body)
	}
}

func TestActivationCodeFlow(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, _, _ := h.startBuy("user@example.com")
	f.setStatus("pay-"+flowID, "succeeded", true)
	h.post("/v1/webhooks/yookassa", webhook("pay-"+flowID))
	mailCode := codeRe.FindString(h.lastMail().Body)
	_, page := h.get("/paid/" + flowID + "/" + h.srv.paidSecret(flowID))
	if mailCode == "" || codeRe.FindString(page) != mailCode {
		t.Fatalf("mail %q and page code must match: %s", mailCode, page)
	}
	// Input is forgiving: lower case, no dash, look-alike characters.
	typed := strings.ToLower(strings.ReplaceAll(mailCode, "-", " "))
	d := dev(1)
	c, b := h.activateByCode(typed, d)
	if c != 200 || b["status"] != "ok" {
		t.Fatalf("activate_code: %d %v", c, b)
	}
	if c, b := h.activateByCode(mailCode, d); c != 401 || errCode(b) != "invalid_code" {
		t.Fatalf("a code works once: %d %v", c, b)
	}
}

func TestActivationCodeExpiryAndIndistinguishable(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, _, link := h.restoreLink("user@example.com")
	_, body, _ := h.form(link+"/confirm", nil, nil)
	code := codeRe.FindString(body)
	h.now = h.now.Add(24*time.Hour + time.Second)
	c1, b1 := h.activateByCode(code, dev(1))
	c2, b2 := h.activateByCode("ZZZZ-ZZZZ", dev(1))
	c3, b3 := h.activateByCode("bad", dev(1))
	if c1 != 401 || c2 != 401 || c3 != 401 || errCode(b1) != "invalid_code" || fmt.Sprint(b1) != fmt.Sprint(b2) || fmt.Sprint(b1) != fmt.Sprint(b3) {
		t.Fatalf("expired, unknown and malformed codes must look the same: %v %v %v", b1, b2, b3)
	}
	if c, b := h.post("/v1/activate_code", map[string]string{"code": code, "device_pubkey": "AAAA"}); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("bad key: %d %v", c, b)
	}
}

func TestActivateCodeLimits(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	var last int
	for i := 0; i < 21; i++ {
		last, _ = h.activateByCode("ZZZZ-ZZZZ", dev(1))
	}
	if last != 429 {
		t.Fatalf("21st attempt from one IP: %d", last)
	}
}

func TestActivateCodeGlobalFailureCounter(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1, trusted: true})
	h.addLicense("a@example.com", 3)
	h.addLicense("b@example.com", 3)
	codeFor := func(email string) string {
		h.now = h.now.Add(61 * time.Second)
		_, _, link := h.restoreLink(email)
		_, body, _ := h.form(link+"/confirm", nil, nil)
		return codeRe.FindString(body)
	}
	attempt := func(i int, code string) int {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		c, _ := h.do("POST", "/v1/activate_code", map[string]string{"code": code, "device_pubkey": dev(1).b64()}, map[string]string{"X-Forwarded-For": ip})
		return c
	}
	for i := 0; i < 1999; i++ {
		if c := attempt(i, "ZZZZ-ZZZZ"); c != 401 {
			t.Fatalf("failure %d: %d", i, c)
		}
	}
	// Successes do not count.
	if c := attempt(5000, codeFor("a@example.com")); c != 200 {
		t.Fatalf("success below the threshold: %d", c)
	}
	if c := attempt(5001, codeFor("b@example.com")); c != 200 {
		t.Fatalf("a success must not increase the counter: %d", c)
	}
	attempt(5002, "ZZZZ-ZZZZ") // failure number 2000
	if c := attempt(5003, "ZZZZ-ZZZZ"); c != 429 {
		t.Fatalf("threshold reached: everyone is blocked, got %d", c)
	}
	h.now = h.now.Add(61 * time.Minute)
	if c := attempt(5004, "ZZZZ-ZZZZ"); c != 401 {
		t.Fatalf("the block must end with the window: %d", c)
	}
}

func TestClaimIdempotent5Min(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	h.form(link+"/confirm", nil, nil)
	d := dev(1)
	c, first := h.claim(verifier, d)
	if c != 200 || first["status"] != "ok" {
		t.Fatalf("%d %v", c, first)
	}
	if c, b := h.claim(verifier, dev(2)); b["status"] != "expired" || c != 200 {
		t.Fatalf("another device must get expired: %v", b)
	}
	h.now = h.now.Add(4 * time.Minute)
	c, again := h.claim(verifier, d)
	if c != 200 || again["status"] != "ok" || again["license"].(map[string]any)["devices_used"].(float64) != 1 {
		t.Fatalf("repeat within 5 minutes: %d %v", c, again)
	}
	h.now = h.now.Add(2 * time.Minute)
	if _, b := h.claim(verifier, d); b["status"] != "expired" {
		t.Fatalf("after 5 minutes: %v", b)
	}
	// A well-formed verifier that belongs to no flow looks exactly like an expired one.
	unknown := token.B64(bytes32(0x77))
	if c, b := h.claim(unknown, d); c != 200 || b["status"] != "expired" {
		t.Fatalf("unknown verifier: %d %v", c, b)
	}
	if c, b := h.claim("not-a-verifier", d); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("malformed verifier: %d %v", c, b)
	}
}

func TestClaimAfterActivateCode(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	_, body, _ := h.form(link+"/confirm", nil, nil)
	d := dev(1)
	if c, b := h.activateByCode(codeRe.FindString(body), d); c != 200 {
		t.Fatalf("%d %v", c, b)
	}
	if _, b := h.claim(verifier, dev(2)); b["status"] != "expired" {
		t.Fatalf("another device: %v", b)
	}
	if _, b := h.claim(verifier, d); b["status"] != "ok" {
		t.Fatalf("same device within 5 minutes: %v", b)
	}
}

func TestClaimRollbackOnEvictionLimit(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 1)
	devs := []testDevice{dev(1), dev(2)}
	h.activate("user@example.com", devs[0])
	for i := 0; i < 5; i++ { // five evictions are allowed
		if c, b := h.activate("user@example.com", devs[(i+1)%2]); c != 200 || b["replaced_device"] != true {
			t.Fatalf("eviction %d: %d %v", i+1, c, b)
		}
	}
	h.now = h.now.Add(21 * time.Minute)
	flowID, verifier, link := h.restoreLink("user@example.com")
	_, body, _ := h.form(link+"/confirm", nil, nil)
	code := codeRe.FindString(body)
	c, b := h.claim(verifier, dev(3))
	if c != 429 || errCode(b) != "eviction_limit" {
		t.Fatalf("6th eviction: %d %v", c, b)
	}
	fl, err := h.st.FlowByID(context.Background(), flowID)
	if err != nil || fl.State != "confirmed" || fl.Code == "" {
		t.Fatalf("the flow must stay confirmed with its code: %+v %v", fl, err)
	}
	if c, b := h.activateByCode(code, dev(3)); c != 429 || errCode(b) != "eviction_limit" {
		t.Fatalf("the code must hit the same limit: %d %v", c, b)
	}
}

func TestGetLinkConsumesNothing(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	h.addLicense("user@example.com", 3)
	rid, _, link := h.restoreLink("user@example.com")
	bid, _, _ := h.startBuy("other@example.com")
	snap := func(id string) store.Flow {
		fl, err := h.st.FlowByID(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return fl
	}
	r0, b0 := snap(rid), snap(bid)
	for i := 0; i < 3; i++ {
		h.get(link)
		h.get("/f/" + rid)
		h.get("/open")
	}
	h.now = h.now.Add(10 * time.Second) // the paid page may poll, but a pending payment changes nothing
	h.get("/paid/" + bid + "/" + h.srv.paidSecret(bid))
	r1, b1 := snap(rid), snap(bid)
	if fmt.Sprintf("%+v", r0) != fmt.Sprintf("%+v", r1) || fmt.Sprintf("%+v", b0) != fmt.Sprintf("%+v", b1) {
		t.Fatalf("GET changed state:\n%+v\n%+v", r0, r1)
	}
	if r1.State != "email_sent" || r1.Code != "" {
		t.Fatalf("restore flow must still wait for the button: %+v", r1)
	}
}

func TestRestoreLetterLimits(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	h.addLicense("user@example.com", 3)
	send := func(email string) (string, string) {
		flowID, _ := h.newFlow("restore")
		_, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {email}}, nil)
		h.wait()
		return flowID, body
	}
	mails := func() int { h.wait(); return len(h.mailer.all()) }
	_, pageExisting := send("user@example.com")
	if mails() != 1 {
		t.Fatal("first mail expected")
	}
	h.now = h.now.Add(10 * time.Second)
	send("user@example.com")
	if mails() != 1 {
		t.Fatal("a second mail within 60 s must not be sent")
	}
	h.now = h.now.Add(61 * time.Second)
	send("user@example.com")
	h.now = h.now.Add(61 * time.Second)
	send("user@example.com")
	if mails() != 3 {
		t.Fatalf("3 mails per hour expected, got %d", mails())
	}
	h.now = h.now.Add(61 * time.Second)
	send("user@example.com")
	if mails() != 3 {
		t.Fatal("a 4th mail within an hour must not be sent")
	}
	_, pageMissing := send("nobody@example.com")
	if pageExisting != pageMissing || mails() != 3 {
		t.Fatal("the page must be identical for unknown addresses and no mail may be sent")
	}
}

func TestOneActiveRestorePerEmail(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, _, old := h.restoreLink("user@example.com")
	h.now = h.now.Add(61 * time.Second)
	_, _, fresh := h.restoreLink("user@example.com")
	if old == fresh {
		t.Fatal("links must differ")
	}
	if code, _ := h.get(old); code != 404 {
		t.Fatalf("the older link must stop working: %d", code)
	}
	if code, body := h.get(fresh); code != 200 || !strings.Contains(body, `data-action="confirm"`) {
		t.Fatalf("%d", code)
	}
}

func TestConfirmPageShowsLabelAndTime(t *testing.T) {
	h := newHarness(t, opts{cfgMod: func(c *config.Config) { c.TZ, _ = time.LoadLocation("Europe/Berlin") }})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	code, body := h.get(link)
	// 1700000000 is 22:13 UTC, 23:13 in Berlin; the label was sanitized to "Pixel 7".
	if code != 200 || !strings.Contains(body, "<time>23:13</time>") || !strings.Contains(body, `<q class="label">Pixel 7</q>`) || !strings.Contains(body, `data-action="deny"`) {
		t.Fatalf("%d %s", code, body)
	}
	code, body, _ = h.form(link+"/deny", nil, nil)
	if code != 200 || !strings.Contains(body, `data-page="denied"`) {
		t.Fatalf("deny: %d %s", code, body)
	}
	if _, b := h.claim(verifier, dev(1)); b["status"] != "failed" {
		t.Fatalf("claim after deny: %v", b)
	}
	if code, _ := h.get(link); code != 404 {
		t.Fatalf("a denied link is dead: %d", code)
	}
}

func TestExpiredFlow(t *testing.T) {
	f := newFakeYookassa(t)
	h := newHarness(t, opts{pay: f.provider("none", 0)})
	flowID, verifier := h.newFlow("buy")
	h.now = h.now.Add(25 * time.Hour)
	if code, body := h.get("/f/" + flowID); code != 410 || !strings.Contains(body, `data-msg="expired"`) {
		t.Fatalf("%d %s", code, body)
	}
	if c, b := h.claim(verifier, dev(1)); c != 200 || b["status"] != "expired" {
		t.Fatalf("%d %v", c, b)
	}
	if code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil); code != 410 || !strings.Contains(body, `data-msg="expired"`) {
		t.Fatalf("email: %d %s", code, body)
	}
	if code, _, _ := h.form("/f/"+flowID+"/pay", nil, nil); code != 410 || f.postCount() != 0 {
		t.Fatalf("pay: %d", code)
	}
}

func TestFlowStartValidation(t *testing.T) {
	h := newHarness(t, opts{})
	_, verifier := h.newFlow("buy")
	_ = verifier
	ch := token.B64(make([]byte, 32))
	bad := map[string]map[string]string{
		"unknown app":  {"app_id": "nope", "kind": "buy", "challenge": ch},
		"bad kind":     {"app_id": "app1", "kind": "sell", "challenge": ch},
		"short chall.": {"app_id": "app1", "kind": "buy", "challenge": token.B64(make([]byte, 31))},
	}
	for name, body := range bad {
		c, b := h.post("/v1/flow/start", body)
		want := "invalid_request"
		if name == "unknown app" {
			want = "unknown_app"
		}
		if c != 400 || errCode(b) != want {
			t.Errorf("%s: %d %v", name, c, b)
		}
	}
	good := map[string]string{"app_id": "app1", "kind": "buy", "challenge": ch}
	if c, _ := h.post("/v1/flow/start", good); c != 201 {
		t.Fatal(c)
	}
	if c, b := h.post("/v1/flow/start", good); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("a repeated challenge must be rejected: %d %v", c, b)
	}
	if c, b := h.post("/v1/flow/claim", map[string]string{"verifier": "x", "device_pubkey": dev(1).b64()}); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("%d %v", c, b)
	}
	if c, b := h.post("/v1/flow/claim", map[string]string{"verifier": verifier, "device_pubkey": token.B64([]byte("short"))}); c != 400 || errCode(b) != "invalid_request" {
		t.Fatalf("unsupported key: %d %v", c, b)
	}
}

func TestEscaping(t *testing.T) {
	h := newHarness(t, opts{})
	cases := map[string]string{
		"Pixel <b>7</b>":            "Pixel b7b",
		"  Façade (été)_1.0-a  ":    "Façade (été)_1.0-a",
		"a\x00b​c‮d\te\nf":          "abcdef",
		strings.Repeat("x", 50):     strings.Repeat("x", 32),
		"<script>alert(1)</script>": "scriptalert(1)script",
		"":                          "",
	}
	for in, want := range cases {
		if got := cleanLabel(in); got != want {
			t.Errorf("cleanLabel(%q) = %q, want %q", in, got, want)
		}
	}
	// A hostile label goes through the real HTTP path and is neutralized on the consent page.
	h.addLicense("user@example.com", 3)
	ch := sha256.Sum256([]byte("label-test"))
	code, body := h.post("/v1/flow/start", map[string]string{"app_id": "app1", "kind": "restore", "challenge": token.B64(ch[:]), "device_label": "Pixel <b>7</b>"})
	if code != 201 {
		t.Fatalf("%d %v", code, body)
	}
	flowID := body["flow_id"].(string)
	h.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil)
	link := strings.TrimPrefix(linkRe.FindString(h.lastMail().Body), publicURL)
	_, page := h.get(link)
	if !strings.Contains(page, `<q class="label">Pixel b7b</q>`) || strings.Contains(page, "<b>") {
		t.Fatalf("label on the consent page: %s", page)
	}
}

func TestIPv6SharesLimit(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1, trusted: true})
	start := func(ip string) int {
		h.seq++
		ch := token.B64(append([]byte{byte(h.seq), byte(h.seq >> 8)}, make([]byte, 30)...))
		c, _ := h.do("POST", "/v1/flow/start", map[string]string{"app_id": "app1", "kind": "buy", "challenge": ch}, map[string]string{"X-Forwarded-For": ip})
		return c
	}
	for i := 0; i < 20; i++ {
		if c := start(fmt.Sprintf("2001:db8:1:2:%x::1", i+1)); c != 201 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if c := start("2001:db8:1:2:ffff::9"); c != 429 {
		t.Fatalf("addresses of one /64 share the limit: %d", c)
	}
	if c := start("2001:db8:1:3::1"); c != 201 {
		t.Fatalf("another /64 has its own budget: %d", c)
	}
	if c := start("198.51.100.7"); c != 201 {
		t.Fatalf("IPv4 is unaffected: %d", c)
	}
	if limitKey("198.51.100.7") != "198.51.100.7" || limitKey("2001:db8:1:2:aaaa::1") != limitKey("2001:db8:1:2:bbbb::2") {
		t.Fatal("limitKey")
	}
}

func TestActivationCodeCollisionRetry(t *testing.T) {
	seq := []string{"K7F3Q9XM", "K7F3Q9XM", "K7F3Q9XM", "BBBB2222"}
	i := 0
	gen := func() (string, error) { v := seq[i]; i++; return v, nil }
	h := newHarness(t, opts{genCode: gen})
	h.addLicense("a@example.com", 3)
	h.addLicense("b@example.com", 3)
	_, _, l1 := h.restoreLink("a@example.com")
	if _, body, _ := h.form(l1+"/confirm", nil, nil); !strings.Contains(body, "K7F3-Q9XM") {
		t.Fatal("first code")
	}
	h.now = h.now.Add(61 * time.Second)
	_, _, l2 := h.restoreLink("b@example.com")
	// The generator returns the taken code twice, then a new one.
	if code, body, _ := h.form(l2+"/confirm", nil, nil); code != 200 || !strings.Contains(body, "BBBB-2222") {
		t.Fatalf("collision must be retried: %d %s", code, body)
	}
	// Endless collisions end in an error, not in a duplicate.
	h2 := newHarness(t, opts{genCode: func() (string, error) { return "K7F3Q9XM", nil }})
	h2.addLicense("a@example.com", 3)
	h2.addLicense("b@example.com", 3)
	_, _, m1 := h2.restoreLink("a@example.com")
	h2.form(m1+"/confirm", nil, nil)
	h2.now = h2.now.Add(61 * time.Second)
	_, _, m2 := h2.restoreLink("b@example.com")
	if code, _, _ := h2.form(m2+"/confirm", nil, nil); code != 500 {
		t.Fatalf("persistent collision: %d", code)
	}
}

func TestActivationCodeVectors(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ActivationCodes []struct {
			Input      string  `json:"input"`
			Normalized *string `json:"normalized"`
		} `json:"activation_codes"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.ActivationCodes) < 8 {
		t.Fatalf("vectors: %v %d", err, len(v.ActivationCodes))
	}
	for _, c := range v.ActivationCodes {
		got, ok := NormalizeCode(c.Input)
		switch {
		case c.Normalized == nil && ok:
			t.Errorf("%q must be invalid, got %q", c.Input, got)
		case c.Normalized != nil && (!ok || got != *c.Normalized):
			t.Errorf("%q: got %q %v, want %q", c.Input, got, ok, *c.Normalized)
		}
	}
	re := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{8}$`)
	for i := 0; i < 200; i++ {
		c, err := NewActivationCode()
		if err != nil || !re.MatchString(c) {
			t.Fatalf("generated code %q: %v", c, err)
		}
		if n, ok := NormalizeCode(FormatCode(c)); !ok || n != c {
			t.Fatalf("generated code must survive formatting and normalization: %q", c)
		}
	}
}

func bytes32(v byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = v
	}
	return b
}

func TestRestoreResubmitKeepsLink(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	h.addLicense("user@example.com", 3)
	flowID, verifier, link := h.restoreLink("user@example.com")
	if link == "" {
		t.Fatal("first mail missing")
	}
	// A double click or "back" and resubmit within 60 s sends nothing and must not kill the link.
	h.now = h.now.Add(5 * time.Second)
	for i := 0; i < 2; i++ {
		if code, body, _ := h.form("/f/"+flowID+"/email", url.Values{"email": {"user@example.com"}}, nil); code != 200 || !strings.Contains(body, `data-page="flow_sent"`) {
			t.Fatalf("resubmit: %d", code)
		}
	}
	h.wait()
	if n := len(h.mailer.all()); n != 1 {
		t.Fatalf("no second mail within 60 s, got %d", n)
	}
	if code, body := h.get(link); code != 200 || !strings.Contains(body, `data-action="confirm"`) {
		t.Fatalf("the first link must keep working: %d", code)
	}
	h.form(link+"/confirm", nil, nil)
	if _, b := h.claim(verifier, dev(1)); b["status"] != "ok" {
		t.Fatalf("claim: %v", b)
	}
	// Changing the address without a new mail must not leave a link that now points at the other address.
	h2 := newHarness(t, opts{rateMult: 1})
	h2.addLicense("user@example.com", 3)
	fid, _, l2 := h2.restoreLink("user@example.com")
	h2.now = h2.now.Add(5 * time.Second)
	h2.form("/f/"+fid+"/email", url.Values{"email": {"other@example.com"}}, nil)
	if code, _ := h2.get(l2); code != 404 {
		t.Fatalf("the old link must die when the address changes: %d", code)
	}
}

func TestRestoreLimitsAreNotScaled(t *testing.T) {
	h := newHarness(t, opts{}) // LICTOR_RATE_MULT = 100
	h.addLicense("user@example.com", 3)
	for i := 0; i < 3; i++ {
		fid, _ := h.newFlow("restore")
		h.form("/f/"+fid+"/email", url.Values{"email": {"user@example.com"}}, nil)
		h.now = h.now.Add(2 * time.Second)
	}
	h.wait()
	if n := len(h.mailer.all()); n != 1 {
		t.Fatalf("the 60 s per-address gap must not be multiplied: %d mails", n)
	}
}

func TestWebBudgetsAreSeparate(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	h.addLicense("user@example.com", 3)
	_, _, link := h.restoreLink("user@example.com") // 1 email POST
	fid, _ := h.newFlow("restore")
	for i := 0; i < 19; i++ {
		h.form("/f/"+fid+"/email", url.Values{"email": {"nobody@example.com"}}, nil)
	}
	if code, _, _ := h.form("/f/"+fid+"/email", url.Values{"email": {"nobody@example.com"}}, nil); code != 429 {
		t.Fatalf("21st e-mail POST from one IP: %d", code)
	}
	if code, body, _ := h.form(link+"/confirm", nil, nil); code != 200 || !strings.Contains(body, `data-page="confirm_done"`) {
		t.Fatalf("the confirm budget is separate: %d", code)
	}
}

func TestDenyAfterConfirmCancels(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	_, body, _ := h.form(link+"/confirm", nil, nil)
	code := codeRe.FindString(body)
	if c, body, _ := h.form(link+"/deny", nil, nil); c != 200 || !strings.Contains(body, `data-page="denied"`) {
		t.Fatalf("deny: %d", c)
	}
	if _, b := h.claim(verifier, dev(1)); b["status"] != "failed" {
		t.Fatalf("claim after Yes then No must fail: %v", b)
	}
	if c, b := h.activateByCode(code, dev(1)); c != 401 || errCode(b) != "invalid_code" {
		t.Fatalf("the code must be dead: %d %v", c, b)
	}
	if c, _ := h.get(link); c != 404 {
		t.Fatalf("the link must be dead: %d", c)
	}
}

func TestDenyAfterClaimDoesNotPretend(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	h.form(link+"/confirm", nil, nil)
	d := dev(1)
	if _, b := h.claim(verifier, d); b["status"] != "ok" {
		t.Fatalf("%v", b)
	}
	code, body, _ := h.form(link+"/deny", nil, nil)
	if code != 200 || strings.Contains(body, `data-page="denied"`) || !strings.Contains(body, `data-msg="used"`) {
		t.Fatalf("the page must say the restore was already used: %d %s", code, body)
	}
	if _, b := h.claim(verifier, d); b["status"] != "ok" {
		t.Fatalf("a claim is not undone by deny: %v", b)
	}
}

func TestTokenResponsesNotCached(t *testing.T) {
	h := newHarness(t, opts{})
	h.addLicense("user@example.com", 3)
	_, verifier, link := h.restoreLink("user@example.com")
	h.form(link+"/confirm", nil, nil)
	rec := h.request("POST", "/v1/flow/claim", strings.NewReader(`{"verifier":"`+verifier+`","device_pubkey":"`+dev(1).b64()+`"}`), nil)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
}

func TestClaimChecksIPBudgetBeforeChallengeKey(t *testing.T) {
	h := newHarness(t, opts{rateMult: 1})
	d := dev(1).b64()
	claim := func(i int) int {
		v := sha256.Sum256([]byte(fmt.Sprintf("random-%d", i)))
		c, _ := h.post("/v1/flow/claim", map[string]string{"verifier": token.B64(v[:]), "device_pubkey": d})
		return c
	}
	for i := 0; i < limClaimIP; i++ {
		if c := claim(i); c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	before := h.srv.limiter.Len()
	for i := limClaimIP; i < limClaimIP+50; i++ {
		if c := claim(i); c != 429 {
			t.Fatalf("over the IP budget: %d", c)
		}
	}
	if after := h.srv.limiter.Len(); after != before {
		t.Fatalf("rejected requests must not add challenge keys: %d -> %d", before, after)
	}
}
