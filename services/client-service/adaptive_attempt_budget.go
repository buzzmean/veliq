package clientservice

import (
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

type adaptiveAttemptKey struct {
	network, profile, host, stage string
	endpoint netip.AddrPort
}

// Only additional first-flight LOCAL opens spend this budget. Ordinary DIRECT
// sockets and existing streams never wait for an experimental trial.
type adaptiveAttemptBudget struct {
	mu sync.Mutex
	next map[adaptiveAttemptKey]time.Time
	recent [4]time.Time
	cursor int
}

func (b *adaptiveAttemptBudget) admit(k adaptiveAttemptKey, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.next[k]) || now.Before(b.recent[b.cursor].Add(time.Second)) {
		return false
	}
	if b.next == nil {
		b.next = make(map[adaptiveAttemptKey]time.Time)
	}
	for key, until := range b.next {
		if !now.Before(until) {
			delete(b.next, key)
		}
	}
	// The first-flight recovery budget is four seconds. Keep competing
	// connections on this target from independently repeating the same trial.
	delay := 6*time.Second + time.Duration(rand.Int64N(int64(4*time.Second)+1))
	b.next[k] = now.Add(delay)
	b.recent[b.cursor] = now
	b.cursor = (b.cursor + 1) % len(b.recent)
	return true
}
