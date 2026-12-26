package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darmoise/lictor-server/internal/store"
	"github.com/darmoise/lictor-server/internal/token"
)

// pendingBuy creates a buy flow that waits for its payment directly through the
// store and registers a pending payment in the fake provider. It returns the
// flow id, the claim verifier and the payment id.
func (h *harness) pendingBuy(f *fakeYookassa, email string) (flowID, verifier, paymentID string) {
	h.t.Helper()
	ctx := context.Background()
	flowID = store.NewID()
	h.seq++
	v := sha256.Sum256([]byte{byte(h.seq), byte(h.seq >> 8), 'r'})
	verifier = token.B64(v[:])
	ch := sha256.Sum256(v[:])
	now := h.now.Unix()
	if err := h.st.StartFlow(ctx, store.Flow{ID: flowID, AppID: "app1", Kind: store.KindBuy, State: store.StateCreated,
		Challenge: ch[:], DeviceLabel: "Pixel 7", CreatedAt: now, ExpiresAt: now + store.FlowTTL}); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.st.SetFlowEmail(ctx, flowID, email, nil); err != nil {
		h.t.Fatal(err)
	}
	paymentID = "pay-" + flowID
	if ok, err := h.st.SetFlowPayment(ctx, flowID, paymentID, "https://pay.example.com/c/"+paymentID); err != nil || !ok {
		h.t.Fatal(ok, err)
	}
	f.set(paymentID, "pending", false, "100.00", "RUB", map[string]string{"lictor": "1", "flow_id": flowID, "app_id": "app1", "product": "premium", "email": email})
	return flowID, verifier, paymentID
}

func (h *harness) licenseCount(email string) int {
	h.t.Helper()
	l, err := h.st.FindLicenses(context.Background(), store.FindQuery{Email: email})
	if err != nil {
		h.t.Fatal(err)
	}
	return len(l)
}

func (h *harness) flowState(id string) string {
	h.t.Helper()
	fl, err := h.st.FlowByID(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return fl.State
}

// reconcileHarness returns a harness without pauses between provider requests.
func reconcileHarness(t *testing.T, f *fakeYookassa, o opts) *harness {
	t.Helper()
	o.pay = f.provider("none", 0)
	h := newHarness(t, o)
	h.srv.reconcilePause = 0
	return h
}

func TestReconcileFulfillsWithoutWebhook(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	flowID, verifier, pid := h.pendingBuy(f, "user@example.com")
	ctx := context.Background()
	if c, n := h.srv.ReconcilePayments(ctx); c != 1 || n != 0 {
		t.Fatalf("pending: %d %d", c, n)
	}
	if h.hasLicense("user@example.com") || h.flowState(flowID) != "email_sent" {
		t.Fatal("a pending payment must change nothing")
	}
	f.setStatus(pid, "succeeded", true)
	if c, n := h.srv.ReconcilePayments(ctx); c != 1 || n != 1 {
		t.Fatalf("succeeded: %d %d", c, n)
	}
	h.wait()
	if !h.hasLicense("user@example.com") || h.flowState(flowID) != "confirmed" {
		t.Fatal("license and confirmed flow expected")
	}
	m := h.mailer.all()
	if len(m) != 1 || m[0].To != "user@example.com" || codeRe.FindString(m[0].Body) == "" {
		t.Fatalf("want one purchase mail with a code: %+v", m)
	}
	_, wantBody := renderedMail(t, "purchase", map[string]string{"App": "Example App", "Code": codeRe.FindString(m[0].Body)})
	if m[0].Body != wantBody {
		t.Fatalf("mail body: %q", m[0].Body)
	}
	if c, b := h.claim(verifier, dev(1)); c != 200 || b["status"] != "ok" {
		t.Fatalf("claim: %d %v", c, b)
	}
	gets := f.getCount()
	if c, n := h.srv.ReconcilePayments(ctx); c != 0 || n != 0 || f.getCount() != gets {
		t.Fatalf("second pass: %d %d", c, n)
	}
	h.wait()
	if len(h.mailer.all()) != 1 {
		t.Fatal("no second mail expected")
	}
	if n := h.licenseCount("user@example.com"); n != 1 {
		t.Fatalf("licenses: %d", n)
	}
}

func TestReconcileCanceled(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	flowID, _, pid := h.pendingBuy(f, "user@example.com")
	f.setStatus(pid, "canceled", false)
	if c, n := h.srv.ReconcilePayments(context.Background()); c != 1 || n != 0 {
		t.Fatalf("%d %d", c, n)
	}
	if h.flowState(flowID) != "failed" || h.hasLicense("user@example.com") {
		t.Fatal("canceled payment must fail the flow")
	}
	if c, _ := h.srv.ReconcilePayments(context.Background()); c != 0 {
		t.Fatalf("a failed flow must not be checked again: %d", c)
	}
	h.wait()
	if len(h.mailer.all()) != 0 {
		t.Fatal("no mail expected")
	}
}

func TestReconcileRejectsMismatch(t *testing.T) {
	var logs bytes.Buffer
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{logOut: &logs})
	cases := map[string]func(id string, meta map[string]string){
		"price":    func(id string, meta map[string]string) { f.set(id, "succeeded", true, "1.00", "RUB", meta) },
		"currency": func(id string, meta map[string]string) { f.set(id, "succeeded", true, "100.00", "USD", meta) },
		"metadata": func(id string, meta map[string]string) {
			meta["lictor"] = "0"
			f.set(id, "succeeded", true, "100.00", "RUB", meta)
		},
	}
	emails := map[string]string{}
	for name, mod := range cases {
		email := name + "@example.com"
		emails[name] = email
		flowID, _, pid := h.pendingBuy(f, email)
		mod(pid, map[string]string{"lictor": "1", "flow_id": flowID, "app_id": "app1", "product": "premium", "email": email})
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if c, n := h.srv.ReconcilePayments(ctx); n != 0 || (i == 0 && c != 3) {
			t.Fatalf("pass %d: %d %d", i, c, n)
		}
	}
	for name, email := range emails {
		if h.hasLicense(email) {
			t.Errorf("%s: license must not be issued", name)
		}
	}
	// Rejected payments are checked at most once per hour and reported once.
	gets := f.getCount()
	if gets != 3 {
		t.Fatalf("provider requests: %d", gets)
	}
	errLines := func() int { return strings.Count(logs.String(), "level=ERROR") }
	if got := errLines(); got != 2 { // price and currency mismatches log an error; missing metadata is a warning
		t.Fatalf("error lines: %d\n%s", got, logs.String())
	}
	h.now = h.now.Add(61 * time.Minute)
	h.srv.ReconcilePayments(ctx)
	h.srv.ReconcilePayments(ctx)
	if f.getCount() != gets+3 {
		t.Fatalf("hourly recheck: %d requests", f.getCount()-gets)
	}
	if got := errLines(); got != 2 {
		t.Fatalf("a rejected payment must be reported once, error lines: %d", got)
	}
	if strings.Contains(logs.String(), "@example.com") {
		t.Fatalf("log leaks an address: %s", logs.String())
	}
}

func TestReconcileBatchLimit(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	var ids []string
	for i := 0; i < 52; i++ {
		fid, _, _ := h.pendingBuy(f, "u"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+"@example.com")
		ids = append(ids, fid)
	}
	if c, _ := h.srv.ReconcilePayments(context.Background()); c != 50 || f.getCount() > 50 {
		t.Fatalf("checked %d, requests %d", c, f.getCount())
	}
}

func TestReconcileRotatesThroughManyFlows(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	pids := map[string]bool{}
	for i := 0; i < 60; i++ {
		_, _, pid := h.pendingBuy(f, "user"+strings.Repeat("a", i/26)+string(rune('a'+i%26))+"@example.com")
		pids[pid] = true
	}
	seen := map[string]int{}
	for i := 0; i < 3; i++ {
		h.srv.ReconcilePayments(context.Background())
	}
	h.srv.recon.mu.Lock()
	for pid := range pids {
		if e := h.srv.recon.entries[pid]; e != nil {
			seen[pid]++
		}
	}
	h.srv.recon.mu.Unlock()
	if len(seen) != 60 {
		t.Fatalf("only %d of 60 payments were checked", len(seen))
	}
	// The one that was not reached in the first pass is the first of the second.
	if got := f.getCount(); got < 60 || got > 150 {
		t.Fatalf("requests: %d", got)
	}
}

func TestReconcileAge(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	flowID, _, pid := h.pendingBuy(f, "user@example.com")
	f.setStatus(pid, "succeeded", true)
	h.now = h.now.Add(25 * time.Hour)
	if c, _ := h.srv.ReconcilePayments(context.Background()); c != 0 || f.getCount() != 0 {
		t.Fatalf("a flow older than 24h must not be checked: %d %d", c, f.getCount())
	}
	h.now = h.now.Add(-2 * time.Hour) // 23 hours old
	if c, n := h.srv.ReconcilePayments(context.Background()); c != 1 || n != 1 || h.flowState(flowID) != "confirmed" {
		t.Fatalf("a 23h flow must be checked: %d %d", c, n)
	}
}

func TestReconcileThrottlesOldFlows(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	h.pendingBuy(f, "user@example.com")
	ctx := context.Background()
	h.srv.ReconcilePayments(ctx)
	h.srv.ReconcilePayments(ctx)
	if f.getCount() != 2 {
		t.Fatalf("a young flow is checked on every pass: %d", f.getCount())
	}
	h.now = h.now.Add(2 * time.Hour)
	h.srv.ReconcilePayments(ctx) // first check of an old flow: always
	h.now = h.now.Add(5 * time.Minute)
	h.srv.ReconcilePayments(ctx)
	if f.getCount() != 3 {
		t.Fatalf("an old flow is checked at most every 10 minutes: %d", f.getCount())
	}
	h.now = h.now.Add(6 * time.Minute)
	h.srv.ReconcilePayments(ctx)
	if f.getCount() != 4 {
		t.Fatalf("an old flow is checked again after 10 minutes: %d", f.getCount())
	}
}

func TestReconcileProviderFailure(t *testing.T) {
	var logs bytes.Buffer
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{logOut: &logs})
	var flows []string
	for i := 0; i < 5; i++ {
		fid, _, pid := h.pendingBuy(f, "user"+string(rune('a'+i))+"@example.com")
		f.setStatus(pid, "succeeded", true)
		flows = append(flows, fid)
	}
	f.mu.Lock()
	f.failGet = true
	f.mu.Unlock()
	ctx := context.Background()
	if c, n := h.srv.ReconcilePayments(ctx); n != 0 || c > 3 || f.getCount() > 3 {
		t.Fatalf("a failing provider must stop the pass after 3 errors: %d %d %d", c, n, f.getCount())
	}
	if strings.Count(logs.String(), "level=WARN") != 1 {
		t.Fatalf("one warning per pass expected:\n%s", logs.String())
	}
	for _, id := range flows {
		if h.flowState(id) != "email_sent" {
			t.Fatal("state must not change")
		}
	}
	f.mu.Lock()
	f.failGet = false
	f.mu.Unlock()
	total := 0
	for i := 0; i < 4 && total < 5; i++ {
		_, n := h.srv.ReconcilePayments(ctx)
		total += n
	}
	if total != 5 {
		t.Fatalf("after recovery all payments must be fulfilled, got %d", total)
	}
}

func TestReconcileRaceWithPaidPageAndWebhook(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	flowID, _, pid := h.pendingBuy(f, "user@example.com")
	f.setStatus(pid, "succeeded", true)
	h.now = h.now.Add(10 * time.Second) // only before the goroutines start
	path := "/paid/" + flowID + "/" + h.srv.paidSecret(flowID)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(3)
		go func() { defer wg.Done(); h.get(path) }()
		go func() { defer wg.Done(); h.post("/v1/webhooks/yookassa", webhook(pid)) }()
		go func() { defer wg.Done(); h.srv.ReconcilePayments(context.Background()) }()
	}
	wg.Wait()
	h.wait()
	if n := h.licenseCount("user@example.com"); n != 1 || len(h.mailer.all()) != 1 || h.flowState(flowID) != "confirmed" {
		t.Fatalf("licenses %d, mails %d, state %s", n, len(h.mailer.all()), h.flowState(flowID))
	}
}

func TestRunReconciler(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	h.srv.reconcileDelay = 5 * time.Millisecond
	flowID, _, pid := h.pendingBuy(f, "user@example.com")
	f.setStatus(pid, "succeeded", true)
	ctx, cancel := context.WithCancel(context.Background())
	h.srv.RunReconciler(ctx, 10*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for h.flowState(flowID) != "confirmed" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.flowState(flowID) != "confirmed" || !h.hasLicense("user@example.com") {
		t.Fatal("the background reconciler must issue the license")
	}
	cancel()
	done := make(chan struct{})
	go func() { h.srv.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the reconciler must stop after cancel")
	}
	h.wait()
	if len(h.mailer.all()) != 1 {
		t.Fatalf("mails: %d", len(h.mailer.all()))
	}
}

func TestRunReconcilerDisabled(t *testing.T) {
	f := newFakeYookassa(t)
	h := reconcileHarness(t, f, opts{})
	h.srv.reconcileDelay = time.Millisecond
	h.pendingBuy(f, "user@example.com")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.srv.RunReconciler(ctx, 0)
	time.Sleep(50 * time.Millisecond)
	if f.getCount() != 0 {
		t.Fatalf("interval 0 must not start anything: %d requests", f.getCount())
	}
	h2 := newHarness(t, opts{}) // no provider
	h2.srv.RunReconciler(ctx, time.Second)
	if c, n := h2.srv.ReconcilePayments(ctx); c != 0 || n != 0 {
		t.Fatal(c, n)
	}
}
