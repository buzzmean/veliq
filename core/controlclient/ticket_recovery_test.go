package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/security"
)

// A fast verified TLS handshake on a path that drops ticket requests must
// not starve the other, reachable entry point on each new signed proof.
func TestControlTicketSlowHealthyEntry(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []string
	proofs := map[string]bool{}
	var origin string
	handler := func(role string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var p security.Proof
			if r.Method != "POST" || r.URL.Path != "/api/v1/auth" || r.Host != origin || r.TLS == nil || json.NewDecoder(r.Body).Decode(&p) != nil || p.Verify(pub, time.Now()) != nil || p.RelayID != "test-relay" {
				t.Error("unexpected request")
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			if proofs[p.Nonce] {
				t.Error("reused proof")
			}
			proofs[p.Nonce] = true
			order = append(order, role)
			mu.Unlock()
			if role == "primary" {
				panic(http.ErrAbortHandler)
			}
			fmt.Fprint(w, "ticket")
		}
	}
	primary := httptest.NewTLSServer(handler("primary"))
	defer primary.Close()
	origin = primary.Listener.Addr().String()
	backup := httptest.NewUnstartedServer(handler("backup"))
	backup.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { time.Sleep(950 * time.Millisecond); return nil, nil }}
	backup.StartTLS()
	defer backup.Close()
	h, paths, err := TrackedHTTPSClient(fallbackTestCA(t, primary), primary.URL, backup.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer h.CloseIdleConnections()
	h.Transport.(*http.Transport).Proxy = nil
	client := Client{BaseURL: primary.URL, HTTP: h, TicketPaths: paths, DeviceID: "test", DeviceKey: key}
	call := func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return client.Ticket(ctx, "test-relay")
	}
	if _, err = call(); err == nil || err.Error() != "control plane request failed" {
		t.Fatalf("first: %v", err)
	}
	if got := paths.Snapshot(); got.TicketFailures != 1 || got.TicketFailedPath != "primary" {
		t.Fatal(got)
	}
	value, err := call()
	mu.Lock()
	defer mu.Unlock()
	if err != nil || string(value) != "ticket" || len(order) != 2 || order[0] != "primary" || order[1] != "backup" || len(proofs) != 2 {
		t.Fatalf("paths=%v, distinct proofs=%d, error=%v", order, len(proofs), err)
	}
	if p := paths.Snapshot(); p.TicketLastPath != "backup" || p.Backup != 1 || p.Primary != 1 || p.TicketFailures != 1 {
		t.Fatal(p)
	}
}

func TestControlTicketUnavailableAlternate(t *testing.T) {
	for _, mode := range []string{"refused", "handshake_timeout"} {
		t.Run(mode, func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var posts atomic.Int32
			primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, e := io.Copy(io.Discard, r.Body); e != nil {
					t.Error(e)
				}
				if posts.Add(1) == 1 {
					panic(http.ErrAbortHandler)
				}
				fmt.Fprint(w, "ticket")
			}))
			defer primary.Close()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			alternate := listener.Addr().String()
			done := make(chan error, 1)
			if mode == "refused" {
				listener.Close()
			} else {
				go func() {
					conn, e := listener.Accept()
					if e != nil {
						done <- e
						return
					}
					defer conn.Close()
					conn.SetReadDeadline(time.Now().Add(4 * time.Second))
					_, e = io.Copy(io.Discard, conn)
					done <- e
				}()
			}
			h, paths, err := TrackedHTTPSClient(fallbackTestCA(t, primary), primary.URL, alternate)
			if err != nil {
				t.Fatal(err)
			}
			defer h.CloseIdleConnections()
			h.Transport.(*http.Transport).Proxy = nil
			client := Client{BaseURL: primary.URL, HTTP: h, TicketPaths: paths, DeviceID: "test", DeviceKey: key}
			call := func() ([]byte, error) { return client.Ticket(context.Background(), "test-relay") }
			if _, err = call(); err == nil {
				t.Fatal("initial failure not observed")
			}
			if mode == "handshake_timeout" {
				h.Timeout = 350 * time.Millisecond
				if _, err = call(); err == nil || posts.Load() != 1 {
					t.Fatal("unexpected proof on timeout")
				}
				select {
				case err = <-done:
					if err != nil {
						t.Fatalf("dial outlived its request: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("hanging TLS connection left open")
				}
				if p := paths.Snapshot(); p.TicketConnectFailures != 1 || p.TicketFailures != 1 {
					t.Fatal(p)
				}
				h.Timeout = 3 * time.Second
			}
			value, err := call()
			if err != nil || string(value) != "ticket" || posts.Load() != 2 {
				t.Fatalf("primary did not recover: posts=%d err=%v", posts.Load(), err)
			}
		})
	}
}

func TestControlTicketLateDialResult(t *testing.T) {
	p := &TLSPaths{}
	now := time.Now()
	role := "backup"
	newer := &ticketAttempt{paths: p, start: now}
	newer.actual.Store(&role)
	newer.finish(nil, context.DeadlineExceeded)
	late := &ticketAttempt{paths: p, start: now.Add(-time.Second), separate: &http.Transport{}}
	late.finish(nil, context.DeadlineExceeded)
	if p.tickets.preferred != "primary" || p.Snapshot().TicketConnectFailures != 1 {
		t.Fatal("stale dial affected newer preference")
	}
	canceled := &ticketAttempt{paths: p, start: now.Add(time.Second), separate: &http.Transport{}}
	canceled.finish(nil, context.Canceled)
	if p.tickets.preferred != "primary" || p.Snapshot().TicketConnectFailures != 1 {
		t.Fatal("cancellation affected preference")
	}
}
