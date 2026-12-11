package controlclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// HTTPSClientWithFallback optionally races a second TCP entry point to the
// *same* HTTPS server. It never rewrites the URL, Host, TLS identity or trust
// roots. The second entry point must forward bytes, not terminate TLS.
func HTTPSClientWithFallback(caPath, primaryURL, fallbackAddr string) (*http.Client, error) {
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
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.EqualFold(addr, origin) {
			return primaryDial(ctx, network, addr)
		}
		return raceControlPlaneTCP(ctx, primaryDial, network, addr, alternate.String(), 200*time.Millisecond)
	}
	return client, nil
}

type controlPlaneDial func(context.Context, string, string) (net.Conn, error)

func raceControlPlaneTCP(ctx context.Context, dial controlPlaneDial, network, primary, fallback string, delay time.Duration) (net.Conn, error) {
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
	start(primary)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	active := 1
	backupStarted := false
	var failures []error
	startBackup := func() {
		if !backupStarted {
			backupStarted = true
			active++
			start(fallback)
		}
	}

	for active > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			startBackup()
		case r := <-results:
			active--
			if err := ctx.Err(); err != nil {
				if r.conn != nil {
					r.conn.Close()
				}
				return nil, err
			}
			if r.err == nil {
				return r.conn, nil
			}
			if r.conn != nil {
				r.conn.Close()
			}
			failures = append(failures, fmt.Errorf("control plane TCP %s: %w", r.addr, r.err))
			startBackup()
		}
	}
	return nil, errors.Join(failures...)
}
