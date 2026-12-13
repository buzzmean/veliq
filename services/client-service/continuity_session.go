package clientservice

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

// A session supplies exact, transient destinations for a client which supports
// per-request connection overrides. No proxy, DNS or machine settings are edited.
// The launcher must keep the session alive until the client has exited.
type continuitySession struct {
	observations []*slotObservation
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	addresses    map[string]netip.AddrPort
}

func (s *continuitySession) close() {
	s.cancel()
	s.wg.Wait()
}

func (s *continuitySession) destination(host string, port uint16) (netip.AddrPort, error) {
	if err := s.ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	dst, ok := s.addresses[host]
	if !ok || port != 443 {
		return netip.AddrPort{}, errContinuityScope
	}
	return dst, nil
}

func (c *Controller) startContinuitySession(hosts []string) (*continuitySession, error) {
	return startContinuityListeners(c.ctx, hosts, c.continuityEndpoint, func() (net.Listener, error) {
		return net.Listen("tcp4", "127.0.0.1:0")
	})
}

func startContinuityListeners(parent context.Context, hosts []string, endpoint func(string) (*continuityTLS, error), listen func() (net.Listener, error)) (*continuitySession, error) {
	if len(hosts) == 0 || len(hosts) > 8 {
		return nil, errContinuityScope
	}
	ctx, cancel := context.WithCancel(parent)
	s := &continuitySession{ctx: ctx, cancel: cancel, addresses: make(map[string]netip.AddrPort)}
	complete := false
	defer func() {
		if !complete {
			s.close()
		}
	}()
	for _, host := range hosts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, exists := s.addresses[host]; exists {
			return nil, errContinuityScope
		}
		a, err := endpoint(host)
		if err != nil {
			return nil, err
		}
		ln, err := listen()
		if err != nil {
			return nil, err
		}
		addr, err := netip.ParseAddrPort(ln.Addr().String())
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
			ln.Close()
			return nil, errContinuityScope
		}
		s.addresses[host] = addr
		instance := *a
		instance.observation = newSlotObservation()
		s.observations = append(s.observations, instance.observation)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer cancel()
			_ = instance.serve(ctx, ln)
		}()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	complete = true
	return s, nil
}
