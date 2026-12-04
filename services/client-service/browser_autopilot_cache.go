package clientservice

import (
	"container/list"
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/optimizer"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"
)

type browserStage uint8

const (
	stageDirect browserStage = iota
	stageSplit
	stageDisorder
	stageRelay
)

type domainKey struct {
	host, network string
	port          uint16
	tls           bool
}
type domainRoute struct {
	destination netip.AddrPort
	resumeRelay bool
	key         domainKey
	stage       browserStage
	ready       chan struct{}
	pending     bool
	err         error
	expires     time.Time
	element     *list.Element
	timer       *time.Timer
}
type domainRoutes struct {
	spread  optimizer.SpreadConfig
	mu      sync.Mutex
	items   map[domainKey]*domainRoute
	lru     list.List
	offline bool
	limit   int
	ttl     func() time.Duration
}

var errFleetNewFlow = errors.New("browser autopilot fleet requires a new application flow")
var errRouteScope = errors.New("browser autopilot scope changed")
var errRouteCapacity = errors.New("browser autopilot discovery capacity")

func newDomainRoutes() *domainRoutes {
	return &domainRoutes{items: make(map[domainKey]*domainRoute), limit: 2048, ttl: func() time.Duration {
		const base = 10 * time.Minute
		return base - base/5 + time.Duration(rand.Int64N(int64(2*base/5)+1))
	}}
}

// Удаление активной проверки будит ожидающие потоки. Поздний результат не может вернуть старую запись.
func (d *domainRoutes) removeLocked(r *domainRoute, err error) {
	delete(d.items, r.key)
	if r.element != nil {
		d.lru.Remove(r.element)
	}
	if r.pending {
		r.pending = false
		r.err = err
		r.timer.Stop()
		close(r.ready)
	}
}
func (d *domainRoutes) invalidate(network string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.items {
		if r.key.network == network {
			d.removeLocked(r, errRouteScope)
		}
	}
}
func (d *domainRoutes) setOffline(offline bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.offline = offline
	if offline {
		for _, r := range d.items {
			d.removeLocked(r, errRouteScope)
		}
	}
}
func (d *domainRoutes) isOffline() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.offline }

// failed обозначает ровно ту запись, на которой соединение потеряло ответ.
// Из нескольких одновременных отказов только первый вытесняет её и становится лидером.
func (d *domainRoutes) acquire(ctx context.Context, key domainKey, failed *domainRoute) (*domainRoute, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		d.mu.Lock()
		if d.offline {
			d.mu.Unlock()
			return nil, false, errRouteScope
		}
		r := d.items[key]
		resume := r != nil && !r.pending && r.resumeRelay && time.Now().Before(r.expires)
		if r != nil && !r.pending && (r == failed || resume || !time.Now().Before(r.expires)) {
			d.removeLocked(r, nil)
			r = nil
		}
		if r != nil {
			if !r.pending {
				d.lru.MoveToFront(r.element)
				d.mu.Unlock()
				return r, false, nil
			}
			d.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-r.ready:
				if r.err == errFleetNewFlow || (r.err == context.Canceled && ctx.Err() == nil) {
					continue
				}
				return r, false, r.err
			}
		}
		if len(d.items) >= d.limit {
			oldest := d.lru.Back()
			if oldest == nil {
				d.mu.Unlock()
				return nil, false, errRouteCapacity
			}
			d.removeLocked(oldest.Value.(*domainRoute), nil)
		}
		r = &domainRoute{resumeRelay: resume, key: key, ready: make(chan struct{}), pending: true}
		d.items[key] = r
		r.timer = time.AfterFunc(8*time.Second, func() { d.finish(r, stageDirect, context.DeadlineExceeded) })
		d.mu.Unlock()
		return r, true, nil
	}
}
func (d *domainRoutes) finish(r *domainRoute, stage browserStage, err error) {
	d.complete(r, stage, netip.AddrPort{}, err)
}
func (d *domainRoutes) complete(r *domainRoute, stage browserStage, destination netip.AddrPort, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.items[r.key] != r || !r.pending {
		return
	}
	if err != nil && err != errFleetNewFlow {
		d.removeLocked(r, err)
		return
	}
	r.timer.Stop()
	r.destination = destination
	r.stage = stage
	r.resumeRelay = err == errFleetNewFlow
	r.err = err
	r.pending = false
	r.expires = time.Now().Add(d.ttl())
	if r.resumeRelay {
		r.expires = time.Now().Add(5 * time.Second)
	}
	r.element = d.lru.PushFront(r)
	close(r.ready)
}

func (d *domainRoutes) owns(r *domainRoute) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.items[r.key] == r && r.pending
}
