package clientservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

var warzoneDomains = []string{"d2cyf1jgpkmugk.cloudfront.net", "rex-gvs.prod.demonware.net", "user-consent.prod.demonware.net"}

type warzoneStatus struct {
	ResponseTimeouts uint64 `json:"response_timeouts"`
	Listening        bool   `json:"listening"`
	Active           int32  `json:"active"`
	Retries          uint64 `json:"retries"`
	OpenFailures     uint64 `json:"open_failures"`
	OwnerFailures    uint64 `json:"owner_failures"`
	Opened           uint64 `json:"opened"`
	Received         uint64 `json:"received_bytes"`
}

func (w *warzoneForwarder) status() *warzoneStatus {
	if w == nil {
		return nil
	}
	return &warzoneStatus{ResponseTimeouts: w.responseTimeouts.Load(), Listening: w.listening.Load(), Active: w.active.Load(), Retries: w.retries.Load(), OpenFailures: w.failed.Load(), OwnerFailures: w.denied.Load(), Opened: w.opened.Load(), Received: w.received.Load()}
}

type warzoneForwarder struct {
	responseTimeouts                          atomic.Uint64
	responseWait                              time.Duration
	listening                                 atomic.Bool
	retries, failed, denied, opened, received atomic.Uint64
	active                                    atomic.Int32
	mu                                        sync.Mutex
	hosts                                     func(bool) error
	listen                                    func() (net.Listener, error)
	open                                      func(context.Context, net.Conn, string) (net.Conn, error)
	cancel                                    context.CancelFunc
	stopped                                   chan struct{}
	cleanupErr                                error // published by the listener before stopped is closed
	wg                                        sync.WaitGroup
}

func (w *warzoneForwarder) set(parent context.Context, on bool) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		if on {
			select {
			case <-w.stopped:
			default:
				return nil
			}
		}
		w.cancel()
		w.wg.Wait()
		w.cancel = nil
		if w.cleanupErr != nil {
			if err := w.hosts(false); err != nil {
				return errors.Join(w.cleanupErr, err)
			}
		}
		if !on {
			return nil
		}
	} else if !on {
		return w.hosts(false)
	}
	if err := parent.Err(); err != nil {
		return err
	}
	ln, err := w.listen()
	if err != nil {
		return err
	}
	if err = w.hosts(true); err != nil {
		ln.Close()
		return errors.Join(err, w.hosts(false))
	}
	ctx, cancel := context.WithCancel(parent)
	w.listening.Store(true)
	w.cancel = cancel
	w.stopped = make(chan struct{})
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer close(w.stopped)
		defer func() {
			if recover() != nil {
				slog.Error("Warzone listener panicked")
			}
			w.listening.Store(false)
			cancel()
			ln.Close()
			w.cleanupErr = w.hosts(false)
			if w.cleanupErr != nil {
				slog.Error("Warzone hosts cleanup failed", "error", w.cleanupErr)
			}
		}()
		stop := context.AfterFunc(ctx, func() { ln.Close() })
		defer stop()
		slots := make(chan struct{}, 32)
		retries := 0
		for {
			conn, err := ln.Accept()
			if err != nil {
				if browserproxy.RetryAccept(ctx, err, retries) {
					retries++
					continue
				}
				return
			}
			retries = 0
			select {
			case slots <- struct{}{}:
				w.wg.Add(1)
				go func() {
					defer w.wg.Done()
					defer func() { <-slots }()
					defer stopWarzoneOnPanic(cancel)
					w.forward(ctx, conn, cancel)
				}()
			default:
				conn.Close()
			}
		}
	}()
	return nil
}

func stopWarzoneOnPanic(cancel context.CancelFunc) {
	if recover() != nil {
		slog.Error("Warzone connection panicked")
		cancel()
	}
}

func (w *warzoneForwarder) forward(ctx context.Context, conn net.Conn, cancelForwarder context.CancelFunc) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	hello, host, reason := wp.ReadDeferredHello(conn)
	host = strings.ToLower(host)
	if reason != "REASSEMBLY_COMPLETE" || !slices.Contains(warzoneDomains, host) {
		return
	}
	w.active.Add(1)
	counted := true
	defer func() {
		if counted {
			w.active.Add(-1)
		}
	}()
	upstream, err := w.openBeforeHello(ctx, conn, host)
	if err != nil {
		if ctx.Err() == nil {
			if errors.Is(err, errWarzoneOwner) {
				w.denied.Add(1)
			} else {
				w.failed.Add(1)
			}
		}
		counted = false
		remaining := w.active.Add(-1)
		if remaining == 0 && ctx.Err() == nil && !errors.Is(err, errWarzoneOwner) {
			slog.Warn("Warzone update relay unavailable")
			cancelForwarder()
		}
		return
	}
	w.opened.Add(1)
	defer upstream.Close()
	stopUp := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUp()
	// Bound a blocked ClientHello write and the wait for the first reply.
	// Never replay client bytes or cancel another update on timeout.
	wait := w.responseWait
	if wait <= 0 {
		wait = 10 * time.Second
	}
	timer := time.AfterFunc(wait, func() {
		if ctx.Err() == nil {
			w.responseTimeouts.Add(1)
			upstream.Close()
			conn.Close()
		}
	})
	defer timer.Stop()
	if _, err = upstream.Write(hello); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stopWarzoneOnPanic(cancelForwarder)
		_, err := io.Copy(upstream, conn)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok && err == nil {
			half.CloseWrite()
		} else {
			upstream.Close()
		}
	}()
	n, _ := io.Copy(conn, &warzoneReply{src: upstream, timer: timer})
	w.received.Add(uint64(n))
	conn.Close()
	upstream.Close()
	<-done
}

// Stop the timer on receipt, before a slow local reader can block delivery.
type warzoneReply struct {
	src   io.Reader
	timer *time.Timer
}

func (r *warzoneReply) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 && r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	return n, err
}

var errWarzoneOwner = errors.New("Warzone connection owner unavailable")

func (c *Controller) openWarzone(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	src := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	owner, err := c.authorityOwner(ctx, src, conn.LocalAddr().(*net.TCPAddr).AddrPort())
	if err != nil {
		return nil, errors.Join(errWarzoneOwner, err)
	}
	return c.openWarzoneOrigin(ctx, src, owner, host, browserproxy.NewDoHResolver().LookupForUpdate)
}

func (c *Controller) openWarzoneOrigin(ctx context.Context, src netip.AddrPort, owner browserproxy.Owner, host string, lookup browserproxy.DNSLookup) (net.Conn, error) {
	var failures error
	for _, node := range c.relayCandidates(c.gameMeasurementNetwork()) {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, failures)
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		upstream, err := c.openWarzoneVia(attempt, src, owner, host, lookup, node)
		cancel()
		if err == nil {
			if node.id != primaryRelayID {
				slog.Info("Обновления Warzone направлены через резервный релей", "domain", host, "relay", node.id, "previous_errors", failures)
			}
			return upstream, nil
		}
		failures = errors.Join(failures, fmt.Errorf("%s: %w", node.id, err))
		if !c.activationNetworkAllowed() || errors.Is(err, routing.ErrFlowExists) || errors.Is(err, routing.ErrLimit) {
			break
		}
	}
	return nil, errors.Join(errors.New("нет доступного релея для обновлений Warzone"), failures)
}

func (c *Controller) openWarzoneVia(ctx context.Context, src netip.AddrPort, owner browserproxy.Owner, host string, lookup browserproxy.DNSLookup, node relayCandidate) (net.Conn, error) {
	flow := routing.Flow{PID: owner.PID, ProcessPath: owner.Exe, ApplicationID: "warzone-updates", Source: src, OriginService: "warzone-updates",
		PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: node.id}, ExactRelay: true, RelayAddress: node.address, BlockOnFailure: true}}
	open := func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		f := flow
		f.Destination = dst
		if !c.activationNetworkAllowed() {
			return nil, errors.New("Warzone optimization unavailable")
		}
		return c.Engine.OpenTCP(ctx, f)
	}
	// Resolve outside the machine's hosts file and from the relay's network.
	answer, err := lookup(ctx, host, open)
	if err != nil {
		return nil, fmt.Errorf("DNS через релей: %w", err)
	}
	if len(answer.Addresses) == 0 {
		return nil, errors.New("Warzone DNS returned no origin address")
	}
	for _, ip := range answer.Addresses {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var upstream net.Conn
		upstream, err = open(ctx, netip.AddrPortFrom(ip, 443))
		if err == nil {
			return upstream, nil
		}
	}
	return nil, fmt.Errorf("соединение с сервером обновлений: %w", err)
}

// Retry only before handing any client bytes to an upstream. Both attempts
// share the original deadline and repeat ownership and relay checks.
func (w *warzoneForwarder) openBeforeHello(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	up, err := w.open(attempt, conn, host)
	if err == nil || attempt.Err() != nil || errors.Is(err, errWarzoneOwner) || errors.Is(err, routing.ErrLimit) || errors.Is(err, routing.ErrFlowExists) || errors.Is(err, context.Canceled) || !errors.Is(err, context.DeadlineExceeded) {
		return up, err
	}
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-attempt.Done():
		return nil, attempt.Err()
	case <-timer.C:
	}
	if err := attempt.Err(); err != nil {
		return nil, err
	}
	w.retries.Add(1)
	return w.open(attempt, conn, host)
}
