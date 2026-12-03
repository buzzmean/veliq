//go:build linux && veliq_isolated_auto_lab

package clientservice

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/security"
)

// NewIsolatedAutoLabProxy binds a fixture CONNECT listener. Normal builds do
// not include this helper. The fixture injects the authenticated owner, a single
// local DNS answer, and a deterministic refusal for the DIRECT dial.
func NewIsolatedAutoLabProxy(ctx context.Context, cp *controlclient.Client, relayTLS *tls.Config, keys map[string]ed25519.PublicKey, grantID, origin string, scope security.PilotScope, receipt chan<- browserproxy.Record) (*browserproxy.Server, func() (int64, bool), func(), error) {
	c := New(ctx)
	c.clubMode.Store(true)
	c.isolatedPilot.Store(&pilotRuntime{ctx: c.ctx, cp: cp, tls: relayTLS, keys: keys})
	owner := browserproxy.Owner{PID: 1, Birth: 2, Exe: "chrome.exe", Profile: "fixture-auto"}
	raw, err := json.Marshal(pilotAutoRequest{GrantID: grantID, Origin: origin, Scope: scope, Owner: owner})
	if err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	if _, err := c.HandleOwnerIPC(c.ctx, "pilot.arm_auto", raw); err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	cur := profilesResult{profile: profiles.Profile{ID: owner.Profile, Mode: profiles.Auto, Executables: []string{"chrome.exe"}}, network: "fixture", enabled: true}
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	dnsDone := make(chan struct{})
	go func() {
		defer close(dnsDone)
		fiAutoLabDNS(dns, origin, scope.Target.Addr())
	}()
	closeDNS := func() { _ = dns.Close(); <-dnsDone }
	c.BrowserResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" {
			return nil, errors.New("fixture DNS only accepts local UDP")
		}
		return (&net.Dialer{}).DialContext(ctx, "udp4", dns.LocalAddr().String())
	}}
	before := c.fleet.budget.Snapshot()
	var direct atomic.Int64
	s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return owner, nil
		},
		Plan: func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
			if q.Host != origin || q.Port != 443 || !q.Secure || q.Ingress != "PAC_CONNECT" {
				return browserproxy.Plan{}, errors.New("outside fixture CONNECT scope")
			}
			plan, err := c.browserPlanForProfile(ctx, q, cur)
			if err == nil && (plan.Probe != "ORDINARY_DIRECT_FIRST" || plan.Policy.Action != flowpolicy.Direct || plan.Destination != scope.Target) {
				return browserproxy.Plan{}, errors.New("fixture did not produce the real ordinary DIRECT-first plan")
			}
			return plan, err
		},
		OpenPlan: func(openCtx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
			openCtx = context.WithValue(openCtx, pilotAutoRecheckKey{}, func() bool { return true })
			return c.openBrowserPlan(openCtx, cur, q, plan, func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
				if p.Policy.Action != flowpolicy.Direct || p.Destination != scope.Target {
					return nil, errors.New("fixture attempted unexpected ordinary route")
				}
				direct.Add(1)
				return nil, syscall.ECONNREFUSED
			})
		},
		OnDiagnostic: func(r browserproxy.Record) {
			select {
			case receipt <- r:
			default:
			}
		},
	})
	if err != nil {
		closeDNS()
		c.Close()
		return nil, nil, nil, err
	}
	snapshot := func() (int64, bool) { return direct.Load(), c.fleet.budget.Snapshot() == before }
	cleanup := func() {
		_, _ = c.HandleOwnerIPC(c.ctx, "pilot.disarm_auto", nil)
		s.Close()
		closeDNS()
		c.Close()
	}
	return s, snapshot, cleanup, nil
}

func fiAutoLabDNS(conn net.PacketConn, origin string, address netip.Addr) {
	buf := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		var req dnsmessage.Message
		if req.Unpack(buf[:n]) != nil || len(req.Questions) != 1 {
			continue
		}
		q := req.Questions[0]
		reply := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.ID, Response: true, RecursionAvailable: true},
			Questions: req.Questions,
		}
		switch {
		case q.Name.String() != origin+".", q.Class != dnsmessage.ClassINET:
			reply.Header.RCode = dnsmessage.RCodeNameError
		case q.Type == dnsmessage.TypeA:
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: q.Class, TTL: 60},
				Body:   &dnsmessage.AResource{A: address.As4()},
			}}
		}
		if wire, err := reply.Pack(); err == nil {
			_, _ = conn.WriteTo(wire, peer)
		}
	}
}
