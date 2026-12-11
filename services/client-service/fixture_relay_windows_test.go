package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/routing"
	"net"
	"net/netip"
)

// Only the isolated test relay translates the reserved DNS answer.
// The production planner and the authenticated tunnel still run unchanged.
type fixtureTCPRelay struct {
	routing.Relay
	alias, origin netip.AddrPort
}

func (r fixtureTCPRelay) OpenTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst != r.alias || !netip.MustParsePrefix("192.0.2.0/24").Contains(dst.Addr()) || !r.origin.Addr().IsLoopback() || dst.Port() != r.origin.Port() {
		return nil, errors.New("unexpected fixture destination")
	}
	return r.Relay.OpenTCP(ctx, r.origin)
}
func (r fixtureTCPRelay) OpenDatagram(context.Context, netip.AddrPort) (routing.Datagram, error) {
	return nil, errors.New("TCP fixture only")
}
