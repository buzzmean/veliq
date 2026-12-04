package clientservice

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

const adaptiveSplit = "veliq-adaptive-split-v1"
const adaptiveSplitReverse = "veliq-adaptive-split-v1-reverse"

func adaptiveSplitTarget(host string) bool {
	for _, domain := range []string{"googlevideo.com", "youtube.com", "soundcloud.com", "sndcdn.com"} {
		if flowpolicy.DomainMatches(host, domain) {
			return true
		}
	}
	return false
}

// Only the authenticated browser AUTO entry point reaches this ladder. It has no
// background probes, shared failure state or permission to admit a relay.
func (c *Controller) openAdaptiveSplit(ctx context.Context, cur profilesResult, q browserproxy.Request, p browserproxy.Plan, open func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)) (net.Conn, browserproxy.Plan, error) {
	revision := c.policyRevision(cur.profile)
	current := func() bool {
		fresh, err := c.browserProfile(q.Owner)
		return err == nil && fresh.network == cur.network && revision == c.policyRevision(fresh.profile) &&
			c.adaptiveSplitV1 && c.youtubeLocalBetaOriginScope(q) == 0 && c.browserAutoLocalEligible(fresh, q, p)
	}
	ref := &youtubePlanRef{}
	var attempt func(context.Context, string, string, time.Time) (net.Conn, browserproxy.Plan, error)
	attempt = func(work context.Context, strategy, reason string, deadline time.Time) (net.Conn, browserproxy.Plan, error) {
		plan := p
		plan.DirectCandidates = nil
		plan.FirstFlightManaged = true
		plan.Policy = flowpolicy.Result{Action: flowpolicy.Direct, Source: youtubeLadderSource, Fallback: flowpolicy.FailBlock, Reason: reason}
		if !current() {
			return nil, plan, errAutomaticScopeChanged
		}
		if strategy != "" {
			key := adaptiveAttemptKey{network: cur.network, profile: cur.profile.ID, host: q.Host, stage: strategy, endpoint: plan.Destination}
			if !c.browser.adaptiveBudget.admit(key, time.Now()) {
				return nil, plan, errBrowserAutoLocalBusy
			}
			id, engine := c.youtubeEngine(cur, q, plan, strategy)
			if engine == nil {
				return nil, plan, errors.New("adaptive local engine unavailable")
			}
			plan.Policy.Action, plan.Policy.Strategy = flowpolicy.DirectPlus, id
		}
		conn, err := open(work, q, plan)
		if err != nil || conn == nil {
			if conn != nil {
				conn.Close()
			}
			if err == nil {
				err = errors.New("adaptive open returned no connection")
			}
			return nil, plan, err
		}
		ref.set(plan, conn)
		applied := false
		return browserproxy.WatchRelayOrigin(conn, browserproxy.OriginConfig{
			Context: c.ctx, Initial: plan.Destination, Health: browserproxy.NewOriginHealth(),
			RecoveryDeadline: deadline, ScopeCurrent: current, ReportReset: true,
			OnFailure: func(failure string) {
				if failure == "ORIGIN_SILENT" || failure == "ORIGIN_RESET" {
					applied = strategy == "" || c.browserTransform(q, plan)
				}
			},
			NextFlow: func(next context.Context, failure string) (net.Conn, error) {
				if strategy == adaptiveSplitReverse || !applied || (failure != "ORIGIN_SILENT" && failure != "ORIGIN_RESET") {
					return nil, errors.New("adaptive recovery lacks scoped reset or silence evidence")
				}
				candidate := adaptiveSplit
				if strategy == adaptiveSplit {
					candidate = adaptiveSplitReverse
				}
				limit, _ := next.Deadline()
				conn, _, err := attempt(next, candidate, failure, limit)
				return conn, err
			},
		}), plan, nil
	}
	conn, plan, err := attempt(ctx, "", "ADAPTIVE_DIRECT_FIRST", time.Time{})
	if err != nil {
		return nil, plan, err
	}
	return &youtubePlanConn{Conn: conn, ref: ref}, plan, nil
}
