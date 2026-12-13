package clientservice

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func compatConnectFixture(t *testing.T) (*Controller, wp.ProcessIdentity, browserproxy.Request) {
	t.Helper()
	c, b, _ := safeFixture(t, true)
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{192, 0, 2, 43})
	// net.Resolver may read Windows hosts before its custom Dial. Supply
	// the offline DNS fallback as well, only for the fixture's relay names.
	c.BrowserAlternativeDNS = func(_ context.Context, host string, _ browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		if host != "chatgpt.com" && host != "chat.com" {
			return browserproxy.DNSAnswer{}, browserproxy.ErrOriginDNS
		}
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}, nil
	}
	c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	if b.ready.Load() || !c.antiCheat.view.Load().Active {
		t.Fatal("capture not suspended")
	}
	id := wp.ProcessIdentity{PID: 7, CreationTime: 11, Path: "C:/fixture/steamwebhelper.exe"}
	q := browserproxy.Request{Ingress: "PAC_CONNECT", Owner: browserproxy.Owner{PID: 7, Birth: 11, Exe: id.Path, Profile: "owner-system-passthrough"}, Source: netip.MustParseAddrPort("127.0.0.1:50123"), Port: 443, Secure: true, Host: "ordinary.example.org"}
	return c, id, q
}

func TestOwnerConnectCompatibility(t *testing.T) {
	c, id, q := compatConnectFixture(t)
	for _, exe := range []string{"steamwebhelper.exe", "battle.net.exe", "RentalGames2.exe", "codex.exe"} {
		id.Path = "C:/fixture/" + exe
		q.Owner.Exe = id.Path
		for _, host := range []string{"ordinary.example.org", "chat.com", "chatgpt.com"} {
			q.Host = host
			plan, err := c.authorityPlanForOwner(context.Background(), id, q)
			want := flowpolicy.Direct
			if host != "ordinary.example.org" {
				want = flowpolicy.RelayRequired
			}
			if err != nil || plan.Policy.Action != want || want == flowpolicy.RelayRequired && (plan.Policy.Fallback != flowpolicy.Required || plan.Policy.RelayID == "") {
				t.Errorf("%s %s: got %s (%s) %v want %s", exe, host, plan.Policy.Action, plan.Policy.Source, err, want)
			}
			tuple := wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: plan.Destination}
			if raw := c.Classify(id, tuple); !raw.Block || raw.ResolveDomain != nil || raw.OpenDeferred != nil {
				t.Fatal("native classification changed")
			}
		}
	}
	if c.Backend.Status().Ready {
		t.Fatal("capture resumed")
	}
}

func TestOwnerConnectCompatibilityGuards(t *testing.T) {
	c, id, q := compatConnectFixture(t)
	for _, mutate := range []func(*browserproxy.Request){
		func(r *browserproxy.Request) { r.Owner.Birth++ },
		func(r *browserproxy.Request) { r.HintOnly = true },
		func(r *browserproxy.Request) { r.OriginAmbiguous = true },
		func(r *browserproxy.Request) { r.Ingress = "PAC_RECOVERY" },
		func(r *browserproxy.Request) { r.Secure = false },
		func(r *browserproxy.Request) { r.Host = "192.0.2.43" },
	} {
		r := q
		mutate(&r)
		plan, err := c.authorityPlanForOwner(context.Background(), id, r)
		if err == nil && plan.Policy.Action != flowpolicy.Block {
			t.Fatal("ineligible request allowed", r, plan.Policy)
		}
	}
	// Configured unload triggers cannot use the ordinary launcher path.
	trigger, req := id, q
	trigger.Path = "C:/fixture/custom.exe"
	req.Owner.Exe = trigger.Path
	if plan, err := c.authorityPlanForOwner(context.Background(), trigger, req); err == nil && plan.Policy.Action != flowpolicy.Block {
		t.Fatal("configured trigger allowed", plan.Policy)
	}
	if err := c.Profiles.Upsert(profiles.Profile{ID: "blocked", Name: "Blocked", Mode: profiles.Block, Executables: []string{id.Path}, Custom: true}); err != nil {
		t.Fatal(err)
	}
	q.Owner.Profile = "blocked"
	if plan, err := c.authorityPlanForOwner(context.Background(), id, q); err == nil && plan.Policy.Action != flowpolicy.Block {
		t.Fatal("explicit block lost", plan.Policy)
	}
}

// Exercise the actual CONNECT parser and tunnel with an isolated echo peer.
// Windows identity checks and relay admission have a separate Windows test.
func TestOwnerConnectCompatibilityLoopback(t *testing.T) {
	c, id, seed := compatConnectFixture(t)
	for _, host := range []string{"ordinary.example.org", "chat.com"} {
		want := flowpolicy.Direct
		if host == "chat.com" {
			want = flowpolicy.RelayRequired
		}
		s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
			Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
				return seed.Owner, nil
			},
			Plan: func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
				return c.authorityPlanForOwner(ctx, id, q)
			},
			Open: func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
				if p.Policy.Action != want {
					return nil, io.ErrUnexpectedEOF
				}
				a, b := net.Pipe()
				go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
				return a, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		conn, err := net.DialTimeout("tcp", s.Address(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err = io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(conn)
		line, err := r.ReadString('\n')
		if err != nil || !strings.Contains(line, " 200 ") {
			t.Fatalf("%s: %q %v", host, line, err)
		}
		for {
			line, err = r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err = io.WriteString(conn, "echo"); err != nil {
			t.Fatal(err)
		}
		var got [4]byte
		if _, err = io.ReadFull(r, got[:]); err != nil || string(got[:]) != "echo" {
			t.Fatal(err, got)
		}
	}
}

// An installed continuity listener may already own the protected name in
// Windows hosts. Exercise the same plan without consulting a live relay.
func TestOwnerConnectCompatibilityProtectedLocalAnswer(t *testing.T) {
	c, id, q := compatConnectFixture(t)
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{127, 0, 88, 1})
	q.Host = "chatgpt.com"
	p, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || p.Probe != "FORCE_RELAY_DNS_RECOVERED" || p.Policy.Action != flowpolicy.RelayRequired || p.Policy.Fallback != flowpolicy.Required || !browserproxy.PublicDNSAddress(p.Destination.Addr()) {
		t.Fatalf("protected plan: %s %s %v", p.Policy.Action, p.Probe, err)
	}
	c.BrowserAlternativeDNS = func(context.Context, string, browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		return browserproxy.DNSAnswer{}, browserproxy.ErrOriginDNS
	}
	if _, err = c.authorityPlanForOwner(c.ctx, id, q); err == nil {
		t.Fatal("failed protected resolution was accepted")
	}
}
