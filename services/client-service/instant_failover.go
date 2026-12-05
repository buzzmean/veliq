package clientservice

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/transport"
)

type FailoverStatus struct {
	FailoverCount  uint64 `json:"failover_count"`
	LastFailoverMS int64  `json:"last_failover_ms"`
}

type instantFailover struct {
	inspect sync.Mutex
	config  transport.FailoverConfig
	status  atomic.Pointer[FailoverStatus]
	offline atomic.Bool
	// Поля отпечатка защищены refreshNetworkMu.
	base  string
	epoch time.Time
}

func (f *instantFailover) fingerprint() string {
	if f.base == "" || f.epoch.IsZero() {
		return f.base
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s/%d", f.base, f.epoch.UnixNano()))))
}
func (c *Controller) newInstantFailover(ms int) *instantFailover {
	f := new(instantFailover)
	f.status.Store(&FailoverStatus{})
	f.config = transport.FailoverConfig{Silence: time.Duration(ms) * time.Millisecond, Offline: f.offline.Load,
		Changed: func(at time.Time) {
			c.refreshNetworkMu.Lock()
			defer c.refreshNetworkMu.Unlock()
			if at.Sub(f.epoch) < 2*time.Second {
				return
			}
			f.epoch = at
			if old := c.network.Load(); old != nil && old.Fingerprint != "" {
				n := *old
				n.Fingerprint = f.fingerprint()
				c.publishNetwork(n)
				c.fleet.networkChanged()
			}
		},
		Restored: func(elapsed time.Duration) {
			for {
				old := f.status.Load()
				if f.status.CompareAndSwap(old, &FailoverStatus{FailoverCount: old.FailoverCount + 1, LastFailoverMS: elapsed.Milliseconds()}) {
					return
				}
			}
		},
	}
	return f
}
