package clientservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/security"
)

type pilotAutoRequest struct {
	GrantID string              `json:"grant_id"`
	Scope   security.PilotScope `json:"scope"`
	Origin  string              `json:"origin_name"`
	Owner   browserproxy.Owner  `json:"owner"`
}

type pilotAutoRecheckKey struct{}

type pilotAutoArm struct {
	request pilotAutoRequest
	expires time.Time
	ctx     context.Context
	stop    context.CancelFunc
	used    bool
}

func (p *pilotRuntime) handlePilotAutoLocked(method string, raw json.RawMessage) (any, error) {
	if method == "pilot.disarm_auto" {
		if p.auto == nil {
			return p.status, nil
		}
		p.auto.stop()
		p.auto = nil
		p.status = controlclient.PilotReport{Stage: "auto", Code: "disarmed"}
		return p.status, nil
	}
	if p.running || p.auto != nil && time.Now().Before(p.auto.expires) {
		return nil, errors.New("ISOLATED_PILOT_BUSY")
	}
	var q pilotAutoRequest
	if security.Parse(raw, &q) != nil {
		return nil, errors.New("ISOLATED_PILOT_INVALID_SCOPE")
	}
	_, idErr := hex.DecodeString(q.GrantID)
	q.Origin = strings.TrimSuffix(strings.ToLower(q.Origin), ".")
	if idErr != nil || len(q.GrantID) != 32 || q.GrantID != strings.ToLower(q.GrantID) ||
		len(q.Origin) > 253 || !browserproxy.ValidPublicDNSName(q.Origin) ||
		q.Owner.PID == 0 || q.Owner.Birth == 0 || q.Owner.Exe == "" || q.Owner.Profile == "" ||
		!q.Scope.Valid() || q.Scope.Device != p.cp.DeviceID || q.Scope.Target.Port() != 443 ||
		!q.Scope.Target.Addr().Is4() || !browserproxy.PublicDNSAddress(q.Scope.Target.Addr()) {
		return nil, errors.New("ISOLATED_PILOT_INVALID_SCOPE")
	}
	expires := time.Now().Add(time.Minute)
	ctx, stop := context.WithDeadline(p.ctx, expires)
	if p.auto != nil {
		p.auto.stop()
	}
	p.auto = &pilotAutoArm{request: q, expires: expires, ctx: ctx, stop: stop}
	p.status = controlclient.PilotReport{Stage: "auto", Code: "armed"}
	return p.status, nil
}

func (c *Controller) openIsolatedPilotAuto(ctx context.Context, cur profilesResult, q browserproxy.Request, plan browserproxy.Plan, ordinary func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)) (net.Conn, browserproxy.Plan, bool, error) {
	r := c.isolatedPilot.Load()
	lifetime, hasLifetime := browserproxy.ConnectLifetime(ctx)
	recheck, canRecheck := ctx.Value(pilotAutoRecheckKey{}).(func() bool)
	if r == nil || !hasLifetime || !canRecheck {
		return nil, plan, false, nil
	}
	if !cur.enabled || cur.routingDisabled || cur.profile.Mode != profiles.Auto || !browserAuto(cur.profile) ||
		!plan.Enabled || cur.network != plan.Network || plan.Policy.Action != flowpolicy.Direct ||
		plan.Policy.Source != "browser_domain" || plan.Policy.RuleID != "" || plan.Policy.Strategy != "" || plan.Policy.RelayID != "" ||
		q.Ingress != "PAC_CONNECT" || !q.Secure || q.Port != 443 || q.HintOnly || q.OriginAmbiguous ||
		plan.Probe != "ORDINARY_DIRECT_FIRST" || len(plan.DirectCandidates) != 1 || plan.DirectCandidates[0] != plan.Destination ||
		len(plan.RelayCandidates) != 1 || plan.RelayCandidates[0] != plan.Destination ||
		protectedBrowserDomain(q.Host) || c.browserOriginPolicy(q.Host).Kind != "" || browserproxy.KnownDoHEndpoint(q.Host, plan.Destination) {
		return nil, plan, false, nil
	}
	if _, explicit := flowpolicy.Evaluate(cur.profile.Rules, flowpolicy.Input{Protocol: "tcp", Destination: plan.Destination, Domain: q.Host, Network: cur.network}); explicit {
		return nil, plan, false, nil
	}
	r.mu.Lock()
	a := r.auto
	if a == nil || a.ctx.Err() != nil || a.request.Owner != q.Owner ||
		a.request.Origin != strings.TrimSuffix(strings.ToLower(q.Host), ".") || a.request.Scope.Target != plan.Destination {
		r.mu.Unlock()
		return nil, plan, false, nil
	}
	if a.used {
		r.mu.Unlock()
		return nil, plan, true, errors.New("ISOLATED_PILOT_AUTO_ALREADY_USED")
	}
	// Only a retryable socket failure on the exact ordinary target may use FI.
	// No request data exists yet and no working DIRECT socket is displaced.
	r.mu.Unlock()
	direct, stop := context.WithTimeout(ctx, 600*time.Millisecond)
	conn, err := ordinary(direct, q, plan)
	stop()
	if err == nil || ctx.Err() != nil || !retryableDirectOpen(err) {
		return conn, plan, true, err
	}
	if conn != nil {
		_ = conn.Close()
	}
	if !recheck() {
		return nil, plan, true, errors.New("ISOLATED_PILOT_AUTO_SCOPE_CHANGED")
	}
	r.mu.Lock()
	if r.auto != a || a.used || a.ctx.Err() != nil || c.isolatedPilot.Load() != r {
		r.mu.Unlock()
		return nil, plan, true, errors.New("ISOLATED_PILOT_AUTO_SCOPE_CHANGED")
	}
	a.used = true
	r.status = controlclient.PilotReport{Stage: "auto", Code: "opening_fi"}
	r.mu.Unlock()

	flow, cancelFlow := context.WithCancel(lifetime)
	stopArm := context.AfterFunc(a.ctx, cancelFlow)
	// Ensure closure also unregisters the per-flow cancellation hook.
	context.AfterFunc(flow, func() { stopArm() })
	result, err := r.cp.OpenPilotTCPWithLifetime(ctx, flow, true, a.request.GrantID, a.request.Scope, r.keys, r.tls, &c.fleet.budget)
	if err == nil && (!recheck() || flow.Err() != nil || c.isolatedPilot.Load() != r) {
		_ = result.Close()
		err = errors.New("ISOLATED_PILOT_AUTO_SCOPE_CHANGED")
	}
	r.mu.Lock()
	if r.auto == a {
		code := "fi_tcp_opened"
		if err != nil {
			code = "fi_tcp_failed"
		}
		r.status = controlclient.PilotReport{Stage: "auto", Code: code}
	}
	r.mu.Unlock()
	plan.Policy = flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: a.request.Scope.Node, Fallback: flowpolicy.Required, Source: "isolated_pilot_auto", Reason: "Exact ordinary DIRECT open failed before payload"}
	plan.Probe = "ISOLATED_PILOT_AUTO"
	plan.FirstFlightManaged = true
	if err != nil {
		cancelFlow()
		return nil, plan, true, err
	}
	return &pilotAutoConn{Conn: result, cancel: cancelFlow}, plan, true, nil
}

type pilotAutoConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *pilotAutoConn) Close() error {
	defer c.cancel()
	return c.Conn.Close()
}

func (c *pilotAutoConn) CloseWrite() error {
	if c, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return c.Close()
}
