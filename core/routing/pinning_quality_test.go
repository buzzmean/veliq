package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

type pinnedDatagram struct {
	failed bool
	sent   int
}

func (d *pinnedDatagram) Send([]byte) error {
	if d.failed {
		return errors.New("closed")
	}
	d.sent++
	return nil
}
func (d *pinnedDatagram) Receive(context.Context) ([]byte, error) {
	return nil, context.DeadlineExceeded
}
func (d *pinnedDatagram) Close() error { return nil }

type pinnedProvider struct {
	calls int
	d     *pinnedDatagram
}

func (p *pinnedProvider) OpenDatagram(context.Context, netip.AddrPort) (Datagram, error) {
	p.calls++
	return p.d, nil
}
func (p *pinnedProvider) OpenTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, errors.New("unused")
}
func TestExistingUDPFlowNeverMigratesOnAUTOQualityChange(t *testing.T) {
	engine := New(10)
	a, b := &pinnedProvider{d: &pinnedDatagram{}}, &pinnedProvider{d: &pinnedDatagram{}}
	engine.SetRelay("A", a)
	engine.SetRelay("B", b)
	chosen := "A"
	engine.SetAutoSelector(func(Flow) Policy { return Policy{Route: Route{RelayID: chosen}} })
	engine.SetPolicy("game", Policy{Auto: true})
	flow := Flow{Source: netip.MustParseAddrPort("127.0.0.1:11000"), Destination: netip.MustParseAddrPort("127.0.0.1:40000"), PID: 42, ProcessPath: "game.exe", ApplicationID: "game"}
	first, err := engine.OpenUDP(context.Background(), flow)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	chosen = "B"
	if first.Send([]byte{1}) != nil || a.d.sent != 1 || b.calls != 0 {
		t.Fatal("existing flow moved")
	}
	a.d.failed = true
	if first.Send([]byte{2}) == nil || b.calls != 0 {
		t.Fatal("failure reopened existing flow on another relay")
	}
	flow.Source = netip.MustParseAddrPort("127.0.0.1:11001")
	second, err := engine.OpenUDP(context.Background(), flow)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if b.calls != 1 {
		t.Fatal("new flow did not use new AUTO route")
	}
}

type balancedTCPRelay struct {
	calls int
	fail  bool
	peers []net.Conn
}

func (p *balancedTCPRelay) OpenDatagram(context.Context, netip.AddrPort) (Datagram, error) {
	return nil, errors.New("unused")
}
func (p *balancedTCPRelay) OpenTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	p.calls++
	if p.fail {
		return nil, errors.New("fixture relay unavailable")
	}
	a, b := net.Pipe()
	p.peers = append(p.peers, b)
	return a, nil
}
func (p *balancedTCPRelay) cleanup() {
	for _, c := range p.peers {
		_ = c.Close()
	}
}

func TestBalancedTCPFallbackDoesNotUseAnOldEndpointOrMoveActiveFlow(t *testing.T) {
	e := New(10)
	dead, stale, alias, fresh := &balancedTCPRelay{fail: true}, &balancedTCPRelay{}, &balancedTCPRelay{}, &balancedTCPRelay{}
	defer stale.cleanup()
	defer alias.cleanup()
	defer fresh.cleanup()
	e.SetExactRelay("FI", "a", dead)
	e.SetRelay("NL", stale)
	e.SetExactRelay("NL", "new", stale)
	e.SetRelay("legacy", alias)
	p := &Policy{Route: Route{RelayID: "FI"}, Backups: []Route{{RelayID: "NL"}, {RelayID: "legacy"}},
		ExactRelay: true, RelayAddress: "a", ExactBackupAddresses: map[string]string{"NL": "old"}, BlockOnFailure: true,
		ImplicitRelay: true, LegacyBalanceFallback: "legacy"}
	f := Flow{Protocol: "tcp", Source: netip.MustParseAddrPort("127.0.0.1:19000"), Destination: netip.MustParseAddrPort("8.8.4.4:443"), PID: 1, ProcessPath: "client.exe", ApplicationID: "browser", PinnedPolicy: p}
	first, err := e.OpenTCP(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if dead.calls != 1 || stale.calls != 0 || alias.calls != 1 || e.legacyImplicit != 1 {
		t.Fatal("stale endpoint used or not counted", dead.calls, stale.calls, alias.calls, e.legacyImplicit)
	}
	e.SetExactRelay("NL", "old", fresh)
	f.Source = netip.MustParseAddrPort("127.0.0.1:19001")
	second, err := e.OpenTCP(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if fresh.calls != 1 || alias.calls != 1 {
		t.Fatal("new flow did not use correct backup")
	}
	flows := map[uint16]string{}
	for _, r := range e.Snapshot() {
		flows[r.Source.Port()] = r.Route.RelayID
	}
	if flows[19000] != "legacy" || flows[19001] != "NL" {
		t.Fatal("opened flow migrated", flows)
	}
}
