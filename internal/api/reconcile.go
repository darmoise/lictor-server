package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/darmoise/lictor-server/internal/store"
)

// Reconciliation limits. The webhook may be lost (the provider gives up after
// several retries, the server was down), so the server also looks at payments
// that are still waiting.
const (
	reconcileBatch      = 50             // payments checked per pass
	reconcileCandidates = 500            // flows read per pass
	reconcileMaxAge     = 24 * time.Hour // older flows are not checked
	reconcilePause      = 100 * time.Millisecond
	reconcileMaxErrors  = 3                // consecutive errors that end a pass
	reconcilePassLimit  = 2 * time.Minute  // time budget of one pass
	reconcileFirstDelay = 5 * time.Second  // pause before the first pass
	reconcileYoung      = time.Hour        // flows younger than this are checked on every pass
	reconcileOldGap     = 10 * time.Minute // minimal gap between checks of older flows
	reconcileRejectGap  = time.Hour        // minimal gap between checks of rejected payments
)

// checkOutcome is the result of checking one payment.
type checkOutcome int

const (
	outcomePending   checkOutcome = iota // still waiting (or not decidable)
	outcomeFulfilled                     // paid and valid: license issued or already there
	outcomeRejected                      // paid but refused (price, currency or metadata mismatch)
	outcomeCanceled                      // canceled: the flow was marked failed
)

// providerError marks an error of the payment provider (as opposed to storage).
type providerError struct{ error }

func (e providerError) Unwrap() error { return e.error }

type quietKey struct{}

// logRejected logs a refused payment; reconciliation re-checks of an already
// reported payment are only logged at debug level.
func (s *Server) logRejected(ctx context.Context, level slog.Level, msg string, args ...any) {
	if quiet, _ := ctx.Value(quietKey{}).(bool); quiet {
		level = slog.LevelDebug
	}
	s.Log.Log(ctx, level, msg, args...)
}

// checkPayment re-reads the payment of a buy flow from the provider and acts on
// it: a paid payment is fulfilled (idempotent, the same path as the webhook), a
// canceled one fails the flow. A provider error is returned as providerError.
func (s *Server) checkPayment(ctx context.Context, f store.Flow) (checkOutcome, error) {
	p, err := s.Pay.GetPayment(ctx, f.PaymentID)
	if err != nil {
		return outcomePending, providerError{err}
	}
	if p.ID != f.PaymentID {
		s.Log.Warn("payment id mismatch", "flow", f.ID)
		return outcomePending, nil
	}
	switch p.Status {
	case "succeeded":
		ok, err := s.fulfillPayment(ctx, p)
		if err != nil {
			return outcomePending, err
		}
		if !ok {
			return outcomeRejected, nil
		}
		return outcomeFulfilled, nil
	case "canceled":
		if err := s.Store.FailFlow(ctx, f.ID); err != nil {
			return outcomePending, err
		}
		return outcomeCanceled, nil
	}
	return outcomePending, nil
}

// reconcileEntry is what the reconciler remembers about one payment.
type reconcileEntry struct {
	lastChecked time.Time
	rejected    bool
}

// reconcileState lives in memory only: after a restart every payment is checked
// again once.
type reconcileState struct {
	mu      sync.Mutex
	entries map[string]*reconcileEntry
}

// pick drops entries of payments that left the candidate list and returns up to
// limit due flows: never checked ones first, then those checked longest ago.
func (rs *reconcileState) pick(flows []store.Flow, now time.Time, limit int) []store.Flow {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.entries == nil {
		rs.entries = map[string]*reconcileEntry{}
	}
	present := make(map[string]bool, len(flows))
	for _, f := range flows {
		present[f.PaymentID] = true
	}
	for id := range rs.entries {
		if !present[id] {
			delete(rs.entries, id)
		}
	}
	var due []store.Flow
	for _, f := range flows {
		e := rs.entries[f.PaymentID]
		if e != nil {
			gap := time.Duration(0)
			switch {
			case e.rejected:
				gap = reconcileRejectGap
			case now.Sub(time.Unix(f.CreatedAt, 0)) >= reconcileYoung:
				gap = reconcileOldGap
			}
			if now.Sub(e.lastChecked) < gap {
				continue
			}
		}
		due = append(due, f)
	}
	sort.SliceStable(due, func(i, j int) bool {
		ei, ej := rs.entries[due[i].PaymentID], rs.entries[due[j].PaymentID]
		switch {
		case ei == nil:
			return ej != nil
		case ej == nil:
			return false
		}
		return ei.lastChecked.Before(ej.lastChecked)
	})
	if len(due) > limit {
		due = due[:limit]
	}
	return due
}

func (rs *reconcileState) mark(paymentID string, now time.Time, rejected bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.entries == nil {
		rs.entries = map[string]*reconcileEntry{}
	}
	e := rs.entries[paymentID]
	if e == nil {
		e = &reconcileEntry{}
		rs.entries[paymentID] = e
	}
	e.lastChecked = now
	e.rejected = e.rejected || rejected
}

func (rs *reconcileState) forget(paymentID string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	delete(rs.entries, paymentID)
}

func (rs *reconcileState) isRejected(paymentID string) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	e := rs.entries[paymentID]
	return e != nil && e.rejected
}

// ReconcilePayments checks the payments of waiting buy flows once and returns
// how many were checked and how many turned out paid and valid. The provider is
// asked for at most 50 payments per pass, one by one with a short pause.
func (s *Server) ReconcilePayments(ctx context.Context) (checked, fulfilled int) {
	if s.Pay == nil {
		return 0, 0
	}
	now := s.Now()
	flows, err := s.Store.PendingPayments(ctx, now.Unix(), now.Add(-reconcileMaxAge).Unix(), reconcileCandidates)
	if err != nil {
		s.Log.Error("reconcile: list pending payments failed", "err", err)
		return 0, 0
	}
	due := s.recon.pick(flows, now, reconcileBatch)
	var failures int
	var firstErr error
	consecutive := 0
	for i, f := range due {
		if i > 0 && s.reconcilePause > 0 {
			select {
			case <-ctx.Done():
				return checked, fulfilled
			case <-time.After(s.reconcilePause):
			}
		}
		if ctx.Err() != nil {
			break
		}
		cctx := ctx
		if s.recon.isRejected(f.PaymentID) {
			cctx = context.WithValue(ctx, quietKey{}, true)
		}
		checked++
		out, err := s.checkPayment(cctx, f)
		s.recon.mark(f.PaymentID, now, out == outcomeRejected)
		if err != nil {
			failures++
			consecutive++
			var pe providerError
			if errors.As(err, &pe) {
				if firstErr == nil {
					firstErr = pe.error
				}
			} else {
				s.Log.Error("reconcile: payment check failed", "flow", f.ID, "err", err)
			}
			if consecutive >= reconcileMaxErrors {
				break
			}
			continue
		}
		consecutive = 0
		switch out {
		case outcomeFulfilled:
			fulfilled++
			s.recon.forget(f.PaymentID)
			s.Log.Info("reconcile: payment confirmed", "flow", f.ID)
		case outcomeCanceled:
			s.recon.forget(f.PaymentID)
			s.Log.Info("reconcile: payment canceled", "flow", f.ID)
		}
	}
	if firstErr != nil {
		s.Log.Warn("reconcile: payment provider errors", "errors", failures, "first", firstErr.Error())
	}
	return checked, fulfilled
}

// RunReconciler starts the background reconciliation: the first pass after a
// short delay, then one pass per interval. It returns at once when interval is
// not positive or no payment provider is set; otherwise the goroutine ends when
// ctx is canceled and is awaited by Wait.
func (s *Server) RunReconciler(ctx context.Context, interval time.Duration) {
	if interval <= 0 || s.Pay == nil {
		return
	}
	delay := s.reconcileDelay
	if delay <= 0 {
		delay = reconcileFirstDelay
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			s.reconcilePass(ctx)
			// A tick that came during a long pass is dropped, not queued.
			select {
			case <-ticker.C:
			default:
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *Server) reconcilePass(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			s.Log.Error("reconcile pass panicked", "panic", fmt.Sprint(r))
		}
	}()
	pctx, cancel := context.WithTimeout(ctx, reconcilePassLimit)
	defer cancel()
	checked, fulfilled := s.ReconcilePayments(pctx)
	if fulfilled > 0 {
		s.Log.Info("reconcile pass", "checked", checked, "fulfilled", fulfilled)
	}
}
