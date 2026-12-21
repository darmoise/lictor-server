// Package ratelimit is a tiny in-memory sliding-window limiter.
package ratelimit

import (
	"strings"
	"sync"
	"time"
)

// Window is the default (and maximum) sliding window.
const Window = time.Hour

// ProtectedPrefix marks keys (global failure counters) that overflow eviction never drops.
const ProtectedPrefix = "fail:"

// MaxKeys caps the number of tracked keys so that a flood of unique keys cannot
// grow memory without bound.
const MaxKeys = 200000

// Limiter counts events per key. State is lost on restart by design.
type Limiter struct {
	mu      sync.Mutex
	hits    map[string][]time.Time
	now     func() time.Time
	calls   int
	maxKeys int
}

// New returns a limiter; now may be nil (time.Now).
func New(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{hits: map[string][]time.Time{}, now: now, maxKeys: MaxKeys}
}

// Allow records an event for key and reports whether it is within limit
// events per Window. Rejected events are not recorded.
func (l *Limiter) Allow(key string, limit int) bool { return l.AllowIn(key, limit, Window) }

// AllowIn is Allow with a custom window (capped at Window).
func (l *Limiter) AllowIn(key string, limit int, window time.Duration) bool {
	if window <= 0 || window > Window {
		window = Window
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	l.sweep(t)
	v := l.trim(key, t)
	n := 0
	for _, h := range v {
		if h.After(t.Add(-window)) {
			n++
		}
	}
	if n >= limit {
		return false
	}
	l.add(key, v, t)
	return true
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.hits)
}

// add records an event; for a new key at the size cap it first drops expired
// keys and, if that is not enough, an arbitrary tenth of the keys.
func (l *Limiter) add(key string, v []time.Time, t time.Time) {
	if len(v) == 0 && len(l.hits) >= l.maxKeys {
		l.purge(t)
		if len(l.hits) >= l.maxKeys {
			drop := l.maxKeys/10 + 1
			for k := range l.hits {
				if strings.HasPrefix(k, ProtectedPrefix) {
					continue // global failure counters must survive eviction
				}
				delete(l.hits, k)
				if drop--; drop == 0 {
					break
				}
			}
		}
	}
	l.hits[key] = append(v, t)
}

// Exceeded reports whether key already has at least limit events in the last
// Window, without recording anything.
func (l *Limiter) Exceeded(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.trim(key, l.now())) >= limit
}

// Record adds an event for key without checking any limit.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	l.add(key, l.trim(key, t), t)
}

// trim drops events older than Window for key and returns the rest.
func (l *Limiter) trim(key string, t time.Time) []time.Time {
	v := l.hits[key]
	cut := t.Add(-Window)
	i := 0
	for i < len(v) && !v[i].After(cut) {
		i++
	}
	v = v[i:]
	if len(v) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = v
	return v
}

// sweep occasionally removes keys whose events are all older than Window.
func (l *Limiter) sweep(t time.Time) {
	l.calls++
	if l.calls%1000 != 0 {
		return
	}
	l.purge(t)
}

// purge removes keys whose events are all older than Window.
func (l *Limiter) purge(t time.Time) {
	cut := t.Add(-Window)
	for k, v := range l.hits {
		if len(v) == 0 || !v[len(v)-1].After(cut) {
			delete(l.hits, k)
		}
	}
}
