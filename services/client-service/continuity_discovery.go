package clientservice

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Bind before publishing names. Use separate loopback addresses on the
// standard TLS port so ordinary HTTPS clients need no per-request overrides.
// A collision must abort the whole session, never select another process.
func continuityTLSBindings() func() (net.Listener, error) {
	var n byte
	return func() (net.Listener, error) {
		if n >= 8 {
			return nil, errContinuityScope
		}
		n++
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 88, n}), 443)
		return net.Listen("tcp4", addr.String())
	}
}

// Only for a private resolver belonging to the caller's isolated application.
// Never install this table into machine-wide hosts. Name resolution applies to
// every port, so callers must only opt in HTTPS-only destinations.
func (s *continuitySession) privateNames() ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(s.addresses))
	for name := range s.addresses {
		names = append(names, name)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, name := range names {
		dst, err := s.destination(name, 443)
		if err != nil || !dst.Addr().IsLoopback() || dst.Port() != 443 {
			return nil, errContinuityScope
		}
		fmt.Fprintf(&out, "%s %s\n", dst.Addr(), name)
	}
	return []byte(out.String()), nil
}
