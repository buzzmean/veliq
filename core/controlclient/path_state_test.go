package controlclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlBackupWindow(t *testing.T) {
	var p TLSPaths
	start := time.Now()
	if p.delay(start) != 200*time.Millisecond {
		t.Fatal("initial head start")
	}
	p.finish(start, "backup")
	if p.delay(start) != 0 || p.delay(start.Add(30*time.Second)) != 200*time.Millisecond {
		t.Fatal("expiry")
	}
	old := p.Snapshot()
	p.finish(start.Add(time.Second), "primary")
	if p.delay(start.Add(time.Second)) == 0 || p.Snapshot().Switches != 1 || old.LastWinner != "backup" {
		t.Fatal("restore")
	}
	var second TLSPaths
	if second.Snapshot().Primary != 0 || second.delay(start) == 0 {
		t.Fatal("state leaked")
	}
}

func TestControlBackupRecoveryOnce(t *testing.T) {
	var posts atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("wrong method")
		}
		posts.Add(1)
		w.WriteHeader(201)
	})
	primary := httptest.NewUnstartedServer(handler)
	defer primary.Close()
	backup := httptest.NewTLSServer(handler)
	defer backup.Close()
	origin := "https://" + primary.Listener.Addr().String()
	ca := fallbackTestCA(t, backup)
	c, paths, err := TrackedHTTPSClient(ca, origin, backup.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	c.Transport.(*http.Transport).Proxy = nil
	send := func() {
		t.Helper()
		res, err := c.Post(origin+"/ticket", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 201 {
			t.Fatal(res.StatusCode)
		}
		c.CloseIdleConnections()
	}
	send()
	if paths.delay(time.Now()) != 0 {
		t.Fatal("retry still penalized")
	}
	send()
	primary.StartTLS()
	backup.Close()
	send()
	v := paths.Snapshot()
	if posts.Load() != 3 || *v != (TLSPathView{Backup: 2, Primary: 1, LastWinner: "primary", Switches: 1}) {
		t.Fatal(posts.Load(), v)
	}
	if paths.delay(time.Now()) != 200*time.Millisecond {
		t.Fatal("no recovery")
	}
	direct, off, err := TrackedHTTPSClient(ca, origin, "")
	if err != nil || off.Snapshot() != nil || direct.Transport.(*http.Transport).DialTLSContext != nil {
		t.Fatal("disabled path modified")
	}
}

func TestControlFailureAndCancellation(t *testing.T) {
	var p TLSPaths
	fail := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("fixture") }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.race(ctx, fail, "tcp", "a", "b", 0); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := p.race(context.Background(), fail, "tcp", "a", "b", 0); err == nil {
		t.Fatal("no error")
	}
	if *p.Snapshot() != (TLSPathView{Failed: 1}) {
		t.Fatal(p.Snapshot())
	}
}

func TestControlConcurrentWinners(t *testing.T) {
	var p TLSPaths
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.finish(time.Now(), []string{"primary", "backup"}[i%2])
			_ = p.Snapshot()
			_ = p.delay(time.Now())
		}()
	}
	wg.Wait()
	v := p.Snapshot()
	if v.Primary != 32 || v.Backup != 32 || v.Switches < 1 || v.Switches > 63 {
		t.Fatal(v)
	}
}
