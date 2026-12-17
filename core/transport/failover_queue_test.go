package transport

import (
	"context"
	"testing"
	"time"
)

func TestFailoverQueueOrderAndStaleWaiter(t *testing.T) {
	var hold bool
	f := &FailoverConfig{Offline: func() bool { return hold }}
	var a, b, c pathWaiter
	now := time.Now()
	if !f.start(now, &a, pathOutage{}) || f.start(now, &b, pathOutage{}) || f.start(now, &c, pathOutage{}) {
		t.Fatal("не соблюдён предел одной попытки")
	}
	for range 32 {
		if f.start(now, &b, pathOutage{}) {
			t.Fatal("вторая попытка одновременно с первой")
		}
	}
	if len(f.waiting) != 2 {
		t.Fatal("повторные заявки накопились")
	}
	f.finish(false, nil)
	now = f.retry
	// Оба пути запрашивали повтор ещё в течение общей паузы.
	if f.start(now.Add(-pathInterval), &c, pathOutage{}) || f.start(now.Add(-pathInterval), &b, pathOutage{}) {
		t.Fatal("нарушена общая пауза")
	}
	hold = true
	if f.start(now, &b, pathOutage{}) {
		t.Fatal("попытка во время OfflineHold")
	}
	hold = false
	if f.start(now, &a, pathOutage{}) || f.start(now, &c, pathOutage{}) || !f.start(now, &b, pathOutage{}) {
		t.Fatal("нарушен порядок ожидания")
	}
	f.finish(true, nil)
	if f.start(now, &a, pathOutage{}) || !f.start(now, &c, pathOutage{}) {
		t.Fatal("ожидающий путь потерял очередь после успеха соседа")
	}
	f.finish(true, nil)
	if !f.start(now.Add(2*time.Second), &b, pathOutage{}) {
		t.Fatal("устаревшая заявка помешала восстановлению")
	}
	f.finish(true, nil)
}

func TestFailoverQueueWithdraw(t *testing.T) {
	for _, op := range []string{"close", "drain", "replace", "revoke"} {
		t.Run(op, func(t *testing.T) {
			cfg := DefaultPoolConfig()
			f := &FailoverConfig{Offline: func() bool { return false }, Changed: func(time.Time) {}, Restored: func(time.Duration) {}}
			cfg.Failover = f
			factory := func(context.Context) (*Client, error) { return nil, ErrCapacity }
			p, err := NewPool(context.Background(), cfg, factory)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			var busy, active pathWaiter
			now := time.Now()
			if !f.start(now, &busy, pathOutage{}) || f.start(now, p.pathWaiter, pathOutage{}) || f.start(now, &active, pathOutage{}) {
				t.Fatal("очередь не сформирована")
			}
			switch op {
			case "close":
				p.Close()
			case "drain":
				p.SetDraining(true)
			case "replace":
				p.UpdateFactory(factory, true)
			case "revoke":
				p.SetFleetAdmission(true, false, now.Add(time.Hour), true)
			}
			f.finish(true, nil)
			if !f.start(now, &active, pathOutage{}) {
				t.Fatal("отозванная заявка задержала доступный путь")
			}
			f.finish(true, nil)
		})
	}
}
