package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/routing"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestAutopilotCacheBoundsAndStaleLeader(t *testing.T) {
	d := newDomainRoutes()
	d.limit = 2
	for range 64 {
		ttl := d.ttl()
		if ttl < 8*time.Minute || ttl > 12*time.Minute {
			t.Fatal(ttl)
		}
	}
	ctx := context.Background()
	key := func(host string) domainKey { return domainKey{host: host, network: "A", port: 443, tls: true} }
	claim := func(host string) *domainRoute {
		r, lead, err := d.acquire(ctx, key(host), nil)
		if err != nil || !lead {
			t.Fatal(host, lead, err)
		}
		return r
	}
	one := claim("one")
	d.finish(one, stageDirect, nil)
	two := claim("two")
	d.finish(two, stageSplit, nil)
	if _, lead, err := d.acquire(ctx, key("one"), nil); lead || err != nil {
		t.Fatal(lead, err)
	}
	three := claim("three")
	if d.items[key("two")] != nil || len(d.items) != 2 {
		t.Fatal("LRU failed")
	}
	four := claim("four")
	if _, _, err := d.acquire(ctx, key("five"), nil); !errors.Is(err, errRouteCapacity) {
		t.Fatal(err)
	}
	d.invalidate("A")
	d.finish(three, stageRelay, nil)
	d.finish(four, stageSplit, nil)
	if len(d.items) != 0 || three.err != errRouteScope || four.err != errRouteScope {
		t.Fatal("stale completion")
	}
}
func TestAutopilotNetworkErrors(t *testing.T) {
	ctx := context.Background()
	for _, err := range []error{syscall.ECONNRESET, context.DeadlineExceeded, io.EOF} {
		if !autopilotDegraded(ctx, err) {
			t.Fatal(err)
		}
	}
	for _, err := range []error{syscall.ECONNREFUSED, context.Canceled, net.ErrClosed, &net.DNSError{IsTimeout: true}, errors.New("certificate invalid")} {
		if autopilotDegraded(ctx, err) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if autopilotDegraded(ctx, syscall.ECONNRESET) {
		t.Fatal("browser cancel")
	}
}

func TestAutopilotFleetAdmission(t *testing.T) {
	f, now, nodes, _, _ := fleetFixture(t)
	dst := netip.MustParseAddrPort("198.51.100.9:443")
	spread := optimizer.SpreadConfig{Enabled: true, DeviceSeed: 7, ScoreBandMS: 12}
	id := f.browserRelay("fixture-network", dst, spread)
	if id == "" || id == optimizer.Direct {
		t.Fatal(id)
	}
	flow := routing.Flow{OriginReason: autopilotSource, Destination: dst, PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: id}}}
	conn, actual, err := f.OpenTCP(context.Background(), flow)
	if err != nil || actual != id {
		t.Fatal(actual, id, err)
	}
	defer conn.Close()
	// Действующая привязка сохраняется, даже когда селектор мог бы предпочесть другой узел.
	if got := f.browserRelay("fixture-network", dst, spread); got != id {
		t.Fatal(got)
	}
	f.configure(2, now.Add(fleetLoadTTL), true, nodes[:0], "empty")
	if got := f.browserRelay("fixture-network", dst, spread); got != "" {
		t.Fatal("адрес вне подписанной политики", got)
	}
}
func TestAutopilotFleetResumeSingleFlight(t *testing.T) {
	d := newDomainRoutes()
	k := domainKey{host: "fleet.origin.net", network: "A", port: 443, tls: true}
	ctx := context.Background()
	r, lead, err := d.acquire(ctx, k, nil)
	if !lead || err != nil {
		t.Fatal(err)
	}
	d.finish(r, stageRelay, errFleetNewFlow)
	r, lead, err = d.acquire(ctx, k, nil)
	if !lead || !r.resumeRelay || err != nil {
		t.Fatal(lead, err)
	}
	d.finish(r, stageRelay, nil)
	r, lead, err = d.acquire(ctx, k, nil)
	if lead || r.resumeRelay || r.stage != stageRelay || err != nil {
		t.Fatal(lead, err)
	}
}
