package clientservice

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
)

const autopilotSource = "browser_autopilot_v1"

func domesticBrowserHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.HasSuffix(host, ".ru") || strings.HasSuffix(host, ".xn--p1ai") || strings.HasSuffix(host, ".рф")
}

var errAutopilotTransformUnavailable = errors.New("browser autopilot local transform unavailable")

func autopilotDirect() flowpolicy.Result {
	return flowpolicy.Result{Action: flowpolicy.Direct, Source: autopilotSource, Fallback: flowpolicy.FailBlock}
}
func (c *Controller) autopilotOrigin(cur profilesResult, q browserproxy.Request) bool {
	if c.autopilot == nil || !cur.enabled || cur.routingDisabled || cur.profile.Mode != profiles.Auto || !browserAuto(cur.profile) || q.HintOnly || q.OriginAmbiguous || q.Port == 53 {
		return false
	}
	switch q.Ingress {
	case "PAC_CONNECT", "PAC_RECOVERY", "NATIVE_TCP":
	default:
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(q.Host), ".")
	if browserproxy.KnownDoHEndpoint(host, netip.AddrPort{}) || !browserproxy.ValidPublicDNSName(host) {
		return false
	}
	origin := c.browserOriginPolicy(host)
	_, explicit := flowpolicy.Evaluate(cur.profile.Rules, flowpolicy.Input{Protocol: "tcp", Domain: host, Destination: netip.AddrPortFrom(netip.IPv4Unspecified(), q.Port), Network: cur.network})
	// Classified DPI origins have a dedicated DIRECT/LOCAL/relay ladder.
	// The generic first-flight watcher requires independent WAN measurements
	// and can close a fresh CONNECT before that ladder ever sees the request.
	return !explicit && !origin.Protected && origin.Kind != "RELAY" && origin.Kind != "DPI"
}
func (c *Controller) autopilotPlanAllowed(cur profilesResult, q browserproxy.Request, p browserproxy.Plan) bool {
	if !c.autopilotOrigin(cur, q) || !p.Enabled || p.Network != cur.network || p.Policy.Action == flowpolicy.Block || p.YouTubeLocalGeneration != 0 {
		return false
	}
	addr := p.Destination.Addr().Unmap()
	if !addr.IsValid() || (addr.Is4() && !browserproxy.PublicDNSAddress(addr)) || (addr.Is6() && (!addr.IsGlobalUnicast() || addr.IsPrivate())) || browserproxy.KnownDoHEndpoint(q.Host, p.Destination) {
		return false
	}
	_, explicit := flowpolicy.Evaluate(cur.profile.Rules, flowpolicy.Input{Protocol: "tcp", Domain: q.Host, Destination: p.Destination, Network: cur.network})
	return !explicit
}

func autopilotDegraded(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return false
	}
	var ne net.Error
	return (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10060))) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054))) || errors.As(err, &ne) && ne.Timeout()
}

func (f *autopilotFlow) degraded(ctx context.Context, err error) bool {
	if !autopilotDegraded(ctx, err) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return f.wanReady()
	}
	return true
}

type autopilotFlow struct {
	c        *Controller
	cur      profilesResult
	q        browserproxy.Request
	base     browserproxy.Plan
	key      domainKey
	open     func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)
	lifetime context.Context
	stop     context.CancelFunc
	ref      youtubePlanRef
	mu       sync.Mutex
	record   *domainRoute
	leader   bool
	answered atomic.Bool
}

func (c *Controller) openAutopilot(ctx context.Context, cur profilesResult, q browserproxy.Request, p browserproxy.Plan, open func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)) (net.Conn, browserproxy.Plan, error) {
	if !c.autopilotPlanAllowed(cur, q, p) {
		return nil, p, errRouteScope
	}
	q.Host = strings.TrimSuffix(strings.ToLower(q.Host), ".")
	p.Policy = autopilotDirect()
	if cur.network == "" || c.autopilot.isOffline() {
		conn, err := open(ctx, q, p)
		return conn, p, err
	}
	life, stop := context.WithCancel(c.ctx)
	f := &autopilotFlow{c: c, cur: cur, q: q, base: p, key: domainKey{q.Host, cur.network, q.Port, q.Secure}, open: open, lifetime: life, stop: stop}
	stage, err := f.claim(ctx, nil, stageDirect)
	if err != nil {
		stop()
		return nil, p, err
	}
	if !f.leader {
		// A cached escalation is a fallback. A new connection can use a
		// restored provider route immediately, even before cache expiry.
		stage = stageDirect
		// Только адрес из свежего DNS-ответа; после отказа остаются все остальные кандидаты.
		for i, addr := range p.DirectCandidates {
			if i > 0 && addr == f.record.destination {
				candidates := append([]netip.AddrPort(nil), p.DirectCandidates...)
				candidates[0], candidates[i] = candidates[i], candidates[0]
				f.base.Destination, f.base.DirectCandidates = addr, candidates
				break
			}
		}
	}
	conn, actual, err := f.attempt(ctx, stage, 0, time.Time{})
	if err != nil {
		f.finish(stage, err)
		stop()
		return nil, actual, err
	}
	return &autopilotConn{youtubePlanConn: &youtubePlanConn{Conn: conn, ref: &f.ref}, flow: f}, actual, nil
}
func (f *autopilotFlow) claim(ctx context.Context, failed *domainRoute, next browserStage) (browserStage, error) {
	r, lead, err := f.c.autopilot.acquire(ctx, f.key, failed)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	f.record, f.leader = r, lead
	f.mu.Unlock()
	if f.lifetime.Err() != nil {
		f.finish(0, context.Canceled)
		return 0, context.Canceled
	}
	if lead {
		if r.resumeRelay {
			return stageRelay, nil
		}
		return next, nil
	}
	return r.stage, nil
}
func (f *autopilotFlow) finish(stage browserStage, err error) {
	f.mu.Lock()
	r, lead := f.record, f.leader
	f.mu.Unlock()
	if lead {
		f.ref.mu.Lock()
		dst := f.ref.plan.Destination
		f.ref.mu.Unlock()
		f.c.autopilot.complete(r, stage, dst, err)
	}
}
func (f *autopilotFlow) current() bool {
	if f.lifetime.Err() != nil || f.c.autopilot.isOffline() {
		return false
	}
	cur, err := f.c.browserProfile(f.q.Owner)
	return err == nil && f.c.policyRevision(cur.profile) == f.c.policyRevision(f.cur.profile) && f.c.autopilotPlanAllowed(cur, f.q, f.base) && f.c.youtubeLocalBetaOriginScope(f.q) == 0
}
func (f *autopilotFlow) wanReady() bool {
	if f.c.Selector.RecentReply(time.Now(), f.key.network) {
		return true
	}
	return f.managedFleet() && f.c.fleet.browserRelay(f.key.network, f.base.Destination, f.c.autopilot.spread) != ""
}
func (f *autopilotFlow) managedFleet() bool {
	return f.c.fleet.Enabled() && f.c.fleet.ManagesFlow(routing.Flow{ApplicationID: f.cur.profile.ID})
}
func (f *autopilotFlow) plan(stage browserStage, slot int) (browserproxy.Plan, error) {
	p := f.base
	p.Policy = autopilotDirect()
	p.DirectCandidates = nil
	if slot > 0 {
		p.Destination = f.base.DirectCandidates[slot]
	}
	if !f.c.autopilotPlanAllowed(f.cur, f.q, p) {
		return p, errRouteScope
	}
	switch stage {
	case stageSplit, stageDisorder:
		strategy := adaptiveSplit
		if stage == stageDisorder {
			strategy = adaptiveSplitReverse
		}
		id, engine := f.c.youtubeEngine(f.cur, f.q, p, strategy)
		if engine == nil {
			return p, errAutopilotTransformUnavailable
		}
		p.Policy.Action, p.Policy.Strategy = flowpolicy.DirectPlus, id
	case stageRelay:
		m := f.c.Selector.BestRelay(time.Now(), f.key.network, f.c.autopilot.spread)
		id := m.RouteID
		if f.managedFleet() {
			id = f.c.fleet.browserRelay(f.key.network, p.Destination, f.c.autopilot.spread)
		} else {
			p.AutopilotRelayAddress = m.RouteAddress
		}
		if id == "" {
			return p, errors.New("browser autopilot has no healthy measured relay")
		}
		p.Policy.Action, p.Policy.RelayID = flowpolicy.RelayRequired, id
	}
	return p, nil
}
func (f *autopilotFlow) next(ctx context.Context, stage browserStage, slot int, deadline time.Time) (net.Conn, browserproxy.Plan, error) {
	if !f.current() || ctx.Err() != nil {
		return nil, f.base, errRouteScope
	}

	next := stage + 1
	if stage == stageDirect && slot+1 < len(f.base.DirectCandidates) {
		next = stageDirect
		slot++
	} else {
		slot = 0
	}
	if !f.q.Secure || !f.base.Destination.Addr().Is4() || !f.c.youtubeLocalAllowed(f.key.network) {
		if next == stageSplit {
			next = stageRelay
		}
	}
	f.mu.Lock()
	r, lead := f.record, f.leader
	f.mu.Unlock()
	if lead && !f.c.autopilot.owns(r) {
		return nil, f.base, errRouteScope
	}
	if lead && stage == stageRelay {
		return nil, f.base, errors.New("browser autopilot relay failed")
	}
	if !lead {
		if stage == stageDirect && r.stage != stageDirect {
			if next == stageDirect {
				return f.attempt(ctx, next, slot, deadline)
			}
			return f.attempt(ctx, r.stage, 0, deadline)
		}
		if stage != stageDirect {
			next = stageDirect
			slot = 0
		}
		var err error
		next, err = f.claim(ctx, r, next)
		if err != nil {
			return nil, f.base, err
		}
	}
	return f.attempt(ctx, next, slot, deadline)
}
func (f *autopilotFlow) attempt(ctx context.Context, stage browserStage, slot int, deadline time.Time) (net.Conn, browserproxy.Plan, error) {
	if !f.current() {
		return nil, f.base, errRouteScope
	}
	if stage == stageRelay && f.managedFleet() && routing.ExistingFlow(ctx) {
		f.finish(stage, errFleetNewFlow)
		return nil, f.base, errFleetNewFlow
	}
	p, err := f.plan(stage, slot)
	if errors.Is(err, errAutopilotTransformUnavailable) {
		return f.next(ctx, stage, slot, deadline)
	}
	if err != nil {
		return nil, p, err
	}
	work, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	conn, err := f.open(work, f.q, p)
	cancel()
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		if f.degraded(ctx, err) {
			return f.next(ctx, stage, slot, deadline)
		}
		return nil, p, err
	}
	if conn == nil {
		return nil, p, errors.New("browser autopilot empty transport")
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, p, ctx.Err()
	}
	if !f.current() {
		conn.Close()
		return nil, p, errRouteScope
	}
	f.ref.set(p, conn)
	if !f.q.Secure {
		f.mu.Lock()
		leader := f.leader
		f.mu.Unlock()
		if !leader {
			f.answered.Store(true)
			return conn, p, nil
		}
		// Проверка без пользовательских заголовков и тела. Запрос браузера передаём ровно один раз.
		err = f.probeHTTP(ctx, conn)
		conn.Close()
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() && !f.wanReady() {
				return nil, p, err
			}
			if f.degraded(ctx, err) {
				return f.next(ctx, stage, slot, deadline)
			}
			return nil, p, err
		}
		if !f.current() {
			return nil, p, errRouteScope
		}
		f.finish(stage, nil)
		f.answered.Store(true)
		conn, err = f.open(ctx, f.q, p)
		return conn, p, err
	}
	proof := &autopilotHello{Conn: conn, answer: func(valid bool) {
		f.answered.Store(true)
		if !valid || !f.current() {
			f.finish(stage, errRouteScope)
			return
		}
		// Рабочий ответ без фактического преобразования не закрепляет ненужный split.
		learned := stage
		if (stage == stageSplit || stage == stageDisorder) && !f.c.browserTransform(f.q, p) {
			learned = stageDirect
		}
		f.finish(learned, nil)
	}}
	watched := browserproxy.WatchRelayOrigin(proof, browserproxy.OriginConfig{Context: f.lifetime, Initial: p.Destination, Health: browserproxy.NewOriginHealth(), ScopeCurrent: f.current, ReportReset: true, RecoveryDeadline: deadline, Silence: 650 * time.Millisecond,
		NextFlow: func(work context.Context, why string) (net.Conn, error) {
			if stage == stageRelay {
				return nil, errors.New("browser autopilot relay lost first response")
			}
			switch why {
			case "ORIGIN_RESET", "ORIGIN_SILENT", "ORIGIN_EOF_NO_BYTES":
			default:
				return nil, errors.New("browser autopilot unconfirmed degradation")
			}
			if why != "ORIGIN_RESET" && !f.wanReady() {
				return nil, errors.New("browser autopilot WAN availability unconfirmed")
			}
			until, _ := work.Deadline()
			next, _, err := f.next(work, stage, slot, until)
			if err != nil {
				f.finish(stage, err)
			}
			return next, err
		},
	})
	return watched, p, nil
}
func (f *autopilotFlow) probeHTTP(ctx context.Context, conn net.Conn) error {
	deadline := time.Now().Add(750 * time.Millisecond)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", net.JoinHostPort(f.q.Host, fmt.Sprint(f.q.Port))); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(conn, 4096)
	if _, err := reader.Peek(1); err != nil {
		return err
	}
	line, err := reader.ReadSlice('\n')
	if err == nil {
		fields := strings.Fields(string(line))
		if len(fields) >= 2 {
			_, _, versionOK := http.ParseHTTPVersion(fields[0])
			code, e := strconv.Atoi(fields[1])
			if versionOK && e == nil && code >= 100 && code <= 599 {
				return nil
			}
		}
	}
	return errors.New("browser autopilot inconclusive HTTP response")
}

type autopilotConn struct {
	*youtubePlanConn
	flow *autopilotFlow
}

func (c *autopilotConn) Close() error {
	c.flow.stop()
	c.flow.finish(0, context.Canceled)
	return c.youtubePlanConn.Close()
}
func (c *autopilotConn) CloseWrite() error {
	// До ответа origin закрытая вкладка не даёт оснований проверять другой маршрут.
	if !c.flow.answered.Load() {
		c.flow.stop()
		c.flow.finish(0, context.Canceled)
	}
	return c.youtubePlanConn.CloseWrite()
}
