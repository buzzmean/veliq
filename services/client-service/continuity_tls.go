package clientservice

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// One loopback endpoint per exact origin. The caller owns endpoint discovery
// and lifecycle. No system DNS changes or listener creation on service start.
type continuityTLS struct {
	observation *slotObservation
	host        string
	authorize   func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error)
	plan        func(context.Context, browserproxy.Request) (browserproxy.Plan, error)
	open        func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)
}

var errContinuityScope = errors.New("continuity TLS outside protected scope")

func (c *Controller) continuityEndpoint(host string) (*continuityTLS, error) {
	canonical, err := browserproxy.CanonicalHost(host)
	if err != nil || canonical != host || !browserproxy.ValidPublicDNSName(host) || !c.forceRelayHost(host) || domesticBrowserHost(host) || localProxyName(host) {
		return nil, errContinuityScope
	}
	return &continuityTLS{host: host, authorize: c.authorityOwner, plan: c.authorityPlan, open: c.authorityOpen}, nil
}

func (a *continuityTLS) connect(ctx context.Context, conn net.Conn, role *string, opening *bool) (net.Conn, []byte, error) {
	src, e1 := netip.ParseAddrPort(conn.RemoteAddr().String())
	dst, e2 := netip.ParseAddrPort(conn.LocalAddr().String())
	if e1 != nil || e2 != nil || !src.Addr().IsLoopback() || !dst.Addr().IsLoopback() {
		return nil, nil, errContinuityScope
	}
	owner, err := a.authorize(ctx, src, dst)
	if err != nil {
		return nil, nil, err
	}
	hello, name, reason := wp.ReadDeferredHello(conn)
	if reason != "REASSEMBLY_COMPLETE" || strings.ToLower(name) != a.host {
		return nil, nil, errContinuityScope
	}
	q := browserproxy.Request{Owner: owner, Source: src, Host: a.host, Port: 443, Secure: true, Ingress: "CONTINUITY_TLS"}
	p, err := a.plan(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	if !p.Enabled || p.Policy.Action != flowpolicy.RelayRequired || p.Policy.Fallback != flowpolicy.Required ||
		p.Policy.Source != "force_relay" || p.Policy.RelayID != primaryRelayID || !p.Destination.IsValid() ||
		p.Destination.Port() != 443 || !browserproxy.PublicDNSAddress(p.Destination.Addr()) {
		return nil, nil, errContinuityScope
	}
	// authorityOpen revalidates the process identity and current optimization state.
	*role = wp.ContinuityRole(owner.Exe)
	*opening = true
	up, err := a.open(ctx, q, p)
	if err != nil {
		return nil, nil, err
	}
	return up, hello, nil
}

// Preserve the original TLS session. Only the client validates the certificate.
// A failed connection must never cancel other origins or replay any TLS bytes.
func (a *continuityTLS) serveConn(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
	var role string
	var opening bool
	up, hello, err := a.connect(attempt, conn, &role, &opening)
	cancel()
	o := a.observation
	if err != nil {
		if o != nil {
			o.mu.Lock()
			if opening {
				o.openFailed++
			} else {
				o.rejected++
			}
			o.mu.Unlock()
		}
		return err
	}
	var outbound, inbound io.Writer = up, conn
	if o != nil {
		f := o.record(role)
		defer f.closed.Store(true)
		outbound = slotWriter{up, &f.sent}
		inbound = slotWriter{conn, &f.received}
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { up.Close() })
	defer stopUp()
	timer := time.AfterFunc(10*time.Second, func() { up.Close(); conn.Close() })
	defer timer.Stop()
	if _, err = outbound.Write(hello); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		_, e := io.Copy(outbound, conn)
		if half, ok := up.(interface{ CloseWrite() error }); ok && e == nil {
			half.CloseWrite()
		} else {
			up.Close()
		}
		done <- e
	}()
	_, err = io.Copy(inbound, &warzoneReply{src: up, timer: timer})
	conn.Close()
	up.Close()
	return errors.Join(err, <-done)
}

// serve owns the listener and drains its workers before returning. Its lifetime
// belongs to the owner service, never to the capture backend.
func (a *continuityTLS) serve(parent context.Context, ln net.Listener) error {
	defer ln.Close()
	addr, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil || !addr.Addr().IsLoopback() {
		return errContinuityScope
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	slots := make(chan struct{}, slotWorkers)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				_ = a.serveConn(ctx, conn)
			}()
		default:
			if o := a.observation; o != nil {
				o.mu.Lock()
				o.saturated++
				o.mu.Unlock()
			}
			conn.Close()
		}
	}
}
