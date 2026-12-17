package controlclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// HTTPSClientWithFallback optionally races a second TCP/TLS path to the
// *same* HTTPS server. It never rewrites the URL, Host, TLS identity or trust
// roots. The second entry point must forward bytes, not terminate TLS.
func HTTPSClientWithFallback(caPath, primaryURL, fallbackAddr string) (*http.Client, error) {
	client, _, err := TrackedHTTPSClient(caPath, primaryURL, fallbackAddr)
	return client, err
}

func httpsClientWithPaths(caPath, primaryURL, fallbackAddr string, paths *TLSPaths) (*http.Client, error) {
	client, err := HTTPSClient(caPath)
	if err != nil || fallbackAddr == "" {
		return client, err
	}
	u, err := url.Parse(primaryURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("control plane fallback requires a valid HTTPS origin")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	origin := net.JoinHostPort(host, port)
	alternate, err := netip.ParseAddrPort(fallbackAddr)
	if err != nil || alternate.Port() == 0 || alternate.Addr().Zone() != "" ||
		alternate.Addr().IsUnspecified() || alternate.Addr().IsMulticast() {
		return nil, errors.New("control plane fallback must be a unicast IP:port")
	}
	if direct, err := netip.ParseAddrPort(origin); err == nil &&
		direct.Addr().Unmap() == alternate.Addr().Unmap() && direct.Port() == alternate.Port() {
		return nil, errors.New("control plane fallback duplicates primary endpoint")
	}

	transport := client.Transport.(*http.Transport)
	primaryDial := transport.DialContext
	if primaryDial == nil {
		primaryDial = (&net.Dialer{}).DialContext
	}
	// Only a connection that has completed and verified TLS may win. A
	// listening primary can still stall or present the wrong certificate.
	// Keep the default path for proxy connections.
	dial := func(ctx context.Context, network, addr, prefer string) (net.Conn, error) {
		serverName, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		connect := func(ctx context.Context, network, target string) (net.Conn, error) {
			raw, err := primaryDial(ctx, network, target)
			if err != nil {
				return nil, err
			}
			cfg := transport.TLSClientConfig.Clone()
			cfg.ServerName = serverName
			t := tls.Client(raw, cfg)
			if transport.TLSHandshakeTimeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, transport.TLSHandshakeTimeout)
				defer cancel()
			}
			if err := t.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return t, nil
		}
		if !strings.EqualFold(addr, origin) {
			return connect(ctx, network, addr)
		}
		if prefer != "" {
			return paths.dialPaths(ctx, connect, network, addr, alternate.String(), 0, prefer)
		}
		return paths.race(ctx, connect, network, addr, alternate.String(), paths.delay(time.Now()))
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr, "")
	}
	paths.tickets = ticketRouting{origin: origin, alternate: alternate, transport: transport, dial: dial}
	return client, nil
}

type controlPlaneDial func(context.Context, string, string) (net.Conn, error)

func (paths *TLSPaths) race(ctx context.Context, dial controlPlaneDial, network, primary, fallback string, delay time.Duration) (net.Conn, error) {
	return paths.dialPaths(ctx, dial, network, primary, fallback, delay, "")
}

func (paths *TLSPaths) dialPaths(ctx context.Context, dial controlPlaneDial, network, primary, fallback string, delay time.Duration, prefer string) (net.Conn, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		conn net.Conn
		err  error
		addr string
	}
	// Unbuffered: after a winner returns, a late successful dial must close
	// its socket instead of leaving it buffered with no receiver.
	results := make(chan result)
	start := func(addr string) {
		go func() {
			conn, err := dial(raceCtx, network, addr)
			select {
			case results <- result{conn, err, addr}:
			case <-raceCtx.Done():
				if conn != nil {
					conn.Close()
				}
			}
		}()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	first, second := primary, fallback
	if prefer == "backup" {
		first, second = second, first
	}
	start(first)
	active := 1
	secondStarted := false
	var failures []error
	startSecond := func() {
		if !secondStarted {
			secondStarted = true
			active++
			start(second)
		}
	}

	// A recently failed ticket path may still be the fastest TLS peer.
	// Give its alternative this fresh request's connection budget. An
	// actual dial or TLS error still starts the other path immediately,
	// before any proof has been sent. Normal traffic keeps its race.
	var kickoff <-chan time.Time
	if prefer == "" {
		if delay == 0 {
			startSecond()
		} else {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			kickoff = timer.C
		}
	}
	for active > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-kickoff:
			startSecond()
		case r := <-results:
			active--
			if err := ctx.Err(); err != nil {
				if r.conn != nil {
					r.conn.Close()
				}
				return nil, err
			}
			if r.err == nil {
				winner := "primary"
				if r.addr == fallback {
					winner = "backup"
				}
				paths.finish(time.Now(), winner)
				return r.conn, nil
			}
			if r.conn != nil {
				r.conn.Close()
			}
			failures = append(failures, fmt.Errorf("control plane TLS path %s: %w", r.addr, r.err))
			startSecond()
		}
	}
	paths.finish(time.Now(), "")
	return nil, errors.Join(failures...)
}
