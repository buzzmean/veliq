package clientservice

import (
	"context"
	"net/netip"
	"strings"
	"sync"
)

// An application-scoped resolver can be active before a session is ready.
// Publish a complete, immutable set only after every listener is bound.
// Lookup failure is not permission to fall back to a direct connection.
type continuityNameRegistry struct {
	mu      sync.RWMutex
	current *continuitySession
}

func (r *continuityNameRegistry) attach(s *continuitySession) error {
	if s == nil || len(s.addresses) == 0 {
		return errContinuityScope
	}
	for _, addr := range s.addresses {
		if !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() != 443 {
			return errContinuityScope
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if r.current != nil && r.current.ctx.Err() == nil {
		return errContinuityScope
	}
	r.current = s
	return nil
}

func (r *continuityNameRegistry) lookup(host string) (netip.Addr, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.current == nil {
		return netip.Addr{}, errContinuityScope
	}
	dst, err := r.current.destination(strings.ToLower(strings.TrimSuffix(host, ".")), 443)
	if err != nil {
		return netip.Addr{}, err
	}
	return dst.Addr(), nil
}

// Registration belongs to the controller, independent of capture pauses.
// No machine-wide DNS registration or changes to the caller's environment.
func (c *Controller) startResolvedContinuity(r *continuityNameRegistry, hosts []string) (*continuitySession, error) {
	return r.start(c.ctx, hosts, c.continuityEndpoint)
}
func (r *continuityNameRegistry) start(ctx context.Context, hosts []string, endpoint func(string) (*continuityTLS, error)) (*continuitySession, error) {
	s, err := startContinuityListeners(ctx, hosts, endpoint, continuityTLSBindings())
	if err != nil {
		return nil, err
	}
	if err = r.attach(s); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
