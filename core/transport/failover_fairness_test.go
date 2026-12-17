package transport

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Два штатных таймера с разницей 50 мс. Первый путь недоступен,
// второй тоже возвращает ошибку, чтобы не сбрасывать общую паузу.
func TestFailoverSharesRetryWithWaitingRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultPoolConfig()
		cfg.Failover = &FailoverConfig{Offline: func() bool { return false }, Changed: func(time.Time) {}, Restored: func(time.Duration) {}}
		start := time.Now()
		var attempts [2]atomic.Int32
		for i := range attempts {
			p, err := NewPool(context.Background(), cfg, func(context.Context) (*Client, error) {
				attempts[i].Add(1)
				t.Logf("relay=%d elapsed=%v", i, time.Since(start))
				return nil, errors.New("relay unavailable")
			})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			p.mu.Lock()
			p.outage = pathOutage{port: uint16(5000 + i), since: time.Now()}
			p.mu.Unlock()
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(1900 * time.Millisecond)
		synctest.Wait()
		if got := [2]int32{attempts[0].Load(), attempts[1].Load()}; got != [2]int32{1, 1} {
			t.Errorf("attempts in 2s = %v, want [1 1]", got)
		}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		if got := attempts[0].Load() + attempts[1].Load(); got != 2 {
			t.Fatalf("global backoff lost: %d attempts in 9s", got)
		}
	})
}
