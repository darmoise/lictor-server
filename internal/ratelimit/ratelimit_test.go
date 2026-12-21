package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestSlidingWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if !l.Allow("k", 3) {
			t.Fatalf("call %d rejected", i)
		}
	}
	if l.Allow("k", 3) {
		t.Fatal("4th call allowed")
	}
	if !l.Allow("other", 3) {
		t.Fatal("keys must be independent")
	}
	now = now.Add(Window + time.Second)
	if !l.Allow("k", 3) {
		t.Fatal("window did not slide")
	}
}

func TestLimiterWindows(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(func() time.Time { return now })
	if !l.AllowIn("w", 1, 3*time.Second) || l.AllowIn("w", 1, 3*time.Second) {
		t.Fatal("short window: second call within 3 s must be rejected")
	}
	now = now.Add(4 * time.Second)
	if !l.AllowIn("w", 1, 3*time.Second) {
		t.Fatal("short window did not expire")
	}
	// A window longer than the maximum is capped.
	if !l.AllowIn("big", 1, 24*time.Hour) || l.AllowIn("big", 1, 24*time.Hour) {
		t.Fatal("capped window")
	}
	now = now.Add(Window + time.Second)
	if !l.AllowIn("big", 1, 24*time.Hour) {
		t.Fatal("capped window must expire after Window")
	}
	// Stale entries are cleaned for the maximum window.
	l.mu.Lock()
	for i := 0; i < 1000; i++ {
		l.sweep(now.Add(2 * Window))
	}
	n := len(l.hits)
	l.mu.Unlock()
	if n != 0 {
		t.Fatalf("stale keys not swept: %d", n)
	}
}

func TestExceededAndRecord(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(func() time.Time { return now })
	for i := 0; i < 2; i++ {
		if l.Exceeded("f", 2) {
			t.Fatal("exceeded too early")
		}
		l.Record("f")
	}
	if !l.Exceeded("f", 2) {
		t.Fatal("must be exceeded")
	}
	if !l.Exceeded("f", 2) { // checking does not record
		t.Fatal("still exceeded")
	}
	now = now.Add(Window + time.Second)
	if l.Exceeded("f", 2) {
		t.Fatal("must recover after the window")
	}
}

func TestKeyCountIsCapped(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(func() time.Time { return now })
	l.maxKeys = 50
	for i := 0; i < 5000; i++ {
		l.Allow(fmt.Sprintf("k%d", i), 10)
		if l.Len() > l.maxKeys {
			t.Fatalf("map grew to %d keys", l.Len())
		}
	}
	// Expired keys are reclaimed first: after the window nothing live is dropped.
	now = now.Add(Window + time.Second)
	for i := 0; i < 40; i++ {
		l.Record(fmt.Sprintf("fresh%d", i))
	}
	if l.Len() > l.maxKeys || l.Len() < 40 {
		t.Fatalf("keys after the window: %d", l.Len())
	}
	// A key that is still within its limit keeps counting.
	for i := 0; i < 3; i++ {
		if !l.Allow("same", 3) {
			t.Fatal("limit not enforced")
		}
	}
	if l.Allow("same", 3) {
		t.Fatal("limit not enforced")
	}
}

func TestGlobalFailureCounterSurvivesOverflow(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(func() time.Time { return now })
	l.maxKeys = 50
	for i := 0; i < 3; i++ {
		l.Record("fail:global")
	}
	for i := 0; i < 5000; i++ {
		l.Allow(fmt.Sprintf("k%d", i), 10)
	}
	if !l.Exceeded("fail:global", 3) {
		t.Fatal("the global failure counter was evicted")
	}
	if l.Len() > l.maxKeys {
		t.Fatalf("cap exceeded: %d", l.Len())
	}
}
