package controlclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// A successful TLS handshake can precede a stalled or interrupted HTTP
// exchange. Prefer the other verified entry for the next fresh proof only.
// No POST is duplicated or replayed, even if delivery was uncertain.
type ticketRouting struct {
	origin    string
	alternate netip.AddrPort
	transport *http.Transport
	dial      func(context.Context, string, string, string) (net.Conn, error)

	// Mutable fields are protected by TLSPaths.mu.
	preferred string
	until     time.Time
	latest    time.Time
}

type ticketAttempt struct {
	paths    *TLSPaths
	start    time.Time
	actual   atomic.Pointer[string]
	separate *http.Transport
	stopDial context.CancelFunc
}

func (p *TLSPaths) prepareTicket(client *http.Client, req *http.Request) (*http.Client, *http.Request, *ticketAttempt) {
	r := &p.tickets
	base, ok := client.Transport.(*http.Transport)
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	if !ok || base == nil || base != r.transport || req.URL.Scheme != "https" || !strings.EqualFold(net.JoinHostPort(req.URL.Hostname(), port), r.origin) {
		return client, req, nil
	}
	// Leave requests going through a configured proxy entirely to that proxy.
	if base.Proxy != nil {
		if proxy, err := base.Proxy(req); err != nil || proxy != nil {
			return client, req, nil
		}
	}
	a := &ticketAttempt{paths: p, start: time.Now()}
	p.mu.Lock()
	pref := r.preferred
	if !a.start.Before(r.until) {
		pref = ""
	}
	p.mu.Unlock()
	if pref != "" {
		// A reused connection to the affected path would skip DialTLSContext.
		// Isolate this request, without closing any unrelated idle or busy sockets.
		tr := base.Clone()
		// net/http detaches dials from request cancellation to allow
		// reuse. This transport belongs to one proof and must stop even
		// if the client timeout expires during the handshake.
		lifetime, stop := context.WithCancel(req.Context())
		a.stopDial = stop
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := lifetime.Err(); err != nil {
				return nil, err
			}
			bounded, cancel := context.WithCancel(ctx)
			defer cancel()
			unlink := context.AfterFunc(lifetime, cancel)
			defer unlink()
			return r.dial(bounded, network, addr, pref)
		}
		a.separate = tr
		copyClient := *client
		copyClient.Transport = tr
		client = &copyClient
	}
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		peer, ok := info.Conn.RemoteAddr().(*net.TCPAddr)
		if !ok || peer == nil {
			return
		}
		addr := peer.AddrPort()
		role := "primary"
		if addr.Addr().Unmap() == r.alternate.Addr().Unmap() && addr.Port() == r.alternate.Port() {
			role = "backup"
		}
		a.actual.Store(&role)
	}}
	return client, req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), a
}

func ticketPathFailure(response *http.Response, err error) string {
	if errors.Is(err, context.Canceled) {
		return ""
	}
	if response != nil {
		// Never reinterpret a refusal, redirect, throttling or Retry-After.
		if response.Header.Get("Retry-After") != "" {
			return ""
		}
		switch response.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return "gateway_unavailable"
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return ""
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "response_timeout"
	}
	if err != nil {
		return "response_interrupted"
	}
	return ""
}

func (a *ticketAttempt) finish(response *http.Response, err error) {
	if a == nil {
		return
	}
	if a.stopDial != nil {
		a.stopDial()
	}
	if a.separate != nil {
		defer a.separate.CloseIdleConnections()
	}
	actual := a.actual.Load()
	if errors.Is(err, context.Canceled) {
		return
	}
	p := a.paths
	failure := ticketPathFailure(response, err)
	p.mu.Lock()
	defer p.mu.Unlock()
	r := &p.tickets
	if actual == nil {
		if err == nil {
			return
		}
		// No GotConn, so neither the path nor the cause can be inferred.
		// A stalled alternative must not consume every subsequent proof.
		p.view.TicketConnectFailures++
		if !a.start.Before(r.latest) {
			r.latest = a.start
			if a.separate != nil {
				r.preferred = ""
				r.until = time.Time{}
			}
		}
		return
	}
	if failure != "" {
		p.view.TicketFailures++
	}
	// Delayed results of earlier requests cannot replace a newer decision.
	if a.start.Before(r.latest) {
		return
	}
	r.latest = a.start
	p.view.TicketLastPath = *actual
	if failure == "" {
		if *actual != r.preferred {
			r.preferred = ""
			r.until = time.Time{}
		}
		return
	}
	now := time.Now()
	p.view.TicketFailedPath = *actual
	p.view.TicketLastFailure = failure
	p.view.TicketFailedAtMS = now.UnixMilli()
	r.preferred = "backup"
	if *actual == "backup" {
		r.preferred = "primary"
	}
	r.until = now.Add(30 * time.Second)
}
