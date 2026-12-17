package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/security"
)

// Both listeners present the same test identity. Only the HTTP exchange
// fails. Count proofs at the servers, including uncertain responses.
func TestControlTicketSwitchAfterTLS(t *testing.T) {
	for _, mode := range []string{"timeout", "lost_body", "bad_gateway", "refused", "expired", "rate_limit", "retry_after", "redirect", "primary_ok"} {
		t.Run(mode, func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var order []string
			seen := map[string]bool{}
			var origin string
			handler := func(name string) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var proof security.Proof
					if r.Host != origin || r.Method != "POST" || r.URL.Path != "/api/v1/auth" || r.TLS == nil || json.NewDecoder(r.Body).Decode(&proof) != nil || proof.Verify(pub, time.Now()) != nil || proof.RelayID != "test-relay" {
						t.Error("изменились назначение или подписанное подтверждение")
						w.WriteHeader(400)
						return
					}
					mu.Lock()
					if seen[proof.Nonce] {
						t.Error("повтор подтверждения")
					}
					seen[proof.Nonce] = true
					order = append(order, name)
					mu.Unlock()
					if name == "primary" {
						switch mode {
						case "timeout":
							select {
							case <-r.Context().Done():
							case <-time.After(1400 * time.Millisecond):
							}
							return
						case "lost_body":
							w.Header().Set("Content-Length", "50")
							fmt.Fprint(w, "x")
							return
						case "bad_gateway":
							w.WriteHeader(502)
							return
						case "refused":
							w.WriteHeader(403)
							return
						case "expired":
							w.WriteHeader(402)
							return
						case "rate_limit":
							w.WriteHeader(429)
							return
						case "retry_after":
							w.Header().Set("Retry-After", "30")
							w.WriteHeader(503)
							return
						case "redirect":
							http.Redirect(w, r, "/other", 307)
							return
						}
					}
					fmt.Fprint(w, "fixture")
				})
			}
			primary := httptest.NewTLSServer(handler("primary"))
			defer primary.Close()
			backup := httptest.NewTLSServer(handler("backup"))
			defer backup.Close()
			origin = primary.Listener.Addr().String()
			client, paths, err := TrackedHTTPSClient(fallbackTestCA(t, primary), primary.URL, backup.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			client.Transport.(*http.Transport).Proxy = nil
			cp := Client{BaseURL: primary.URL, HTTP: client, DeviceID: "test", DeviceKey: key}
			cp.TicketPaths = paths
			attempt := func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 850*time.Millisecond)
				defer cancel()
				_, e := cp.Ticket(ctx, "test-relay")
				return e
			}
			first := attempt()
			if (mode == "primary_ok") != (first == nil) {
				t.Fatalf("первая попытка: %v", first)
			}
			mu.Lock()
			count := len(order)
			mu.Unlock()
			if count != 1 {
				t.Fatalf("POST на первый вызов: %d", count)
			}
			second := attempt()
			recoverable := mode == "timeout" || mode == "lost_body" || mode == "bad_gateway"
			want := "primary"
			if recoverable {
				want = "backup"
			}
			mu.Lock()
			defer mu.Unlock()
			if len(order) != 2 || order[0] != "primary" || order[1] != want || (second == nil) != (recoverable || mode == "primary_ok") {
				t.Fatalf("два запроса: %v, второй %v", order, second)
			}
			v := paths.Snapshot()
			if v.TicketLastPath != want || (!recoverable && v.TicketFailures != 0) || (recoverable && (v.TicketFailures != 1 || v.TicketFailedAtMS == 0 || v.TicketFailedPath != "primary")) {
				t.Fatal(v)
			}
		})
	}
}

func TestControlTicketPathBounds(t *testing.T) {
	base := &http.Transport{}
	client := &http.Client{Transport: base}
	p := &TLSPaths{tickets: ticketRouting{transport: base, origin: "cp.invalid:443"}}
	req, err := http.NewRequest("POST", "https://cp.invalid/api/v1/auth", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	finish := func(at time.Time, role string, err error) {
		a := &ticketAttempt{paths: p, start: at}
		a.actual.Store(&role)
		a.finish(nil, err)
	}
	finish(now, "backup", context.DeadlineExceeded)
	if p.tickets.preferred != "primary" || p.Snapshot().TicketLastFailure != "response_timeout" {
		t.Fatal("обратное направление")
	}
	finish(now.Add(-time.Second), "primary", errors.New("late"))
	finish(now.Add(time.Second), "primary", context.Canceled)
	if p.tickets.preferred != "primary" || p.Snapshot().TicketLastPath != "backup" {
		t.Fatal("запоздалый результат изменил решение")
	}
	c, _, a := p.prepareTicket(client, req)
	if c == client || a == nil || a.separate == nil {
		t.Fatal("повтор мог использовать прежнее соединение")
	}
	a.finish(nil, context.Canceled)
	p.tickets.until = now.Add(-time.Millisecond)
	c, _, a = p.prepareTicket(client, req)
	if c != client || a == nil || a.separate != nil {
		t.Fatal("не восстановлен штатный выбор")
	}
	a.finish(nil, context.Canceled)
	p.tickets.until = time.Now().Add(time.Minute)
	other := req.Clone(req.Context())
	other.URL.Host = "other.invalid"
	if _, _, a = p.prepareTicket(client, other); a != nil {
		t.Fatal("чужой адрес")
	}
	if _, _, a = p.prepareTicket(&http.Client{Transport: base.Clone()}, req); a != nil {
		t.Fatal("чужой транспорт")
	}
	base.Proxy = http.ProxyURL(&url.URL{Scheme: "https", Host: "proxy.invalid"})
	if c, _, a = p.prepareTicket(client, req); c != client || a != nil {
		t.Fatal("прокси не должен меняться")
	}
}
