package clientservice

import (
	"sync/atomic"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

// Local totals since service start, independent of journal coalescing and
// alert throttling. No host, executable, process ID or free-form key is stored.
var proxyGroups = [...]string{"unknown", "chat", "game", "rental", "launcher", "browser", "other"}
var proxyReasons = [...]string{"compat_block", "policy_block", "plan_dns", "plan_other", "open_dns", "open_other"}

const (
	pauseStrictFallback = "strict_fallback"
	pauseRoute          = "direct_route"
	pauseOrigin         = "restricted_origin"
	pauseAddress        = "restricted_address"
)

// These are subdivisions of compat_block, never additional failures.
var pauseReasons = [...]string{pauseStrictFallback, pauseRoute, pauseOrigin, pauseAddress, "other"}
var sharedPaths = [...]string{"direct_alternative", "relay_bound", "open_failed", "block_one", "block_many", "block_limit", "unconfirmed"}

type proxyEvidence struct {
	shared [len(proxyGroups)][len(sharedPaths)]atomic.Uint64
	totals [len(proxyGroups)][len(proxyReasons)]atomic.Uint64
	guards [len(proxyGroups)][len(pauseReasons)]atomic.Uint64
}

// One outcome per completed proxy record, never one per DNS lookup.
// OPEN and bidirectional application success are distinct observations.
func (p *proxyEvidence) observeSharedAddress(r browserproxy.Record) {
	if r.Plan.SharedAddresses == 0 {
		return
	}
	i := 6
	switch {
	case r.Result == "ORIGIN_PLAN_FAILED":
		i = 3
		if r.Plan.SharedAddresses > 8 {
			i = 5
		} else if r.Plan.SharedAddresses > 1 {
			i = 4
		}
	case r.Result == "UPSTREAM_OPEN_FAILED":
		i = 2
	case r.Plan.Policy.Source == sharedOwnerRelay && r.RelayBound:
		i = 1
	case ordinaryOwnerDirect(r.Plan.Policy) && !r.RelayBound:
		i = 0
	}
	p.shared[proxyGroup(r.Owner)][i].Add(1)
}

func (p *proxyEvidence) sharedSnapshot() map[string]uint64 {
	var out map[string]uint64
	for i, group := range proxyGroups {
		for j, key := range sharedPaths {
			if n := p.shared[i][j].Load(); n != 0 {
				if out == nil {
					out = make(map[string]uint64)
				}
				out[group+"."+key] = n
			}
		}
	}
	return out
}

func pauseGuardIndex(reason string) int {
	for i, key := range pauseReasons {
		if reason == key {
			return i
		}
	}
	return len(pauseReasons) - 1
}

func (p *proxyEvidence) guardSnapshot() map[string]uint64 {
	var out map[string]uint64
	for i, group := range proxyGroups {
		for j, key := range pauseReasons {
			if n := p.guards[i][j].Load(); n != 0 {
				if out == nil {
					out = make(map[string]uint64)
				}
				out[group+"."+key] = n
			}
		}
	}
	return out
}

func proxyGroup(o browserproxy.Owner) int {
	if o.PID == 0 || o.Birth == 0 || o.Exe == "" {
		return 0
	}
	switch exeName(o.Exe) {
	case "chatgpt.exe", "codex.exe":
		return 1
	case "cod.exe", "bootstrapper.exe":
		return 2
	case "rentalgames2.exe":
		return 3
	case "steam.exe", "steamwebhelper.exe", "battle.net.exe":
		return 4
	case "chrome.exe", "msedge.exe":
		return 5
	default:
		return 6
	}
}

func (p *proxyEvidence) observe(r browserproxy.Record) {
	var reason int
	switch r.Result {
	case "ORIGIN_PLAN_FAILED":
		switch {
		case r.Plan.Probe == "ORIGIN_DNS_FAILED":
			reason = 2
		case r.ErrorOperation != "":
			reason = 3
		case r.Plan.Policy.Action != flowpolicy.Block:
			reason = 3
		case r.Plan.Policy.Source == "anticheat_safe_mode":
			reason = 0
		default:
			reason = 1
		}
	case "UPSTREAM_OPEN_FAILED":
		switch r.ErrorCode {
		case "DNS_ERROR", "DNS_NOT_FOUND", "DNS_TIMEOUT":
			reason = 4
		default:
			reason = 5
		}
	default:
		return
	}
	group := proxyGroup(r.Owner)
	p.totals[group][reason].Add(1)
	if reason == 0 {
		p.guards[group][pauseGuardIndex(r.Plan.Policy.Reason)].Add(1)
	}
}

func (p *proxyEvidence) snapshot() map[string]uint64 {
	var out map[string]uint64
	for i, group := range proxyGroups {
		for j, reason := range proxyReasons {
			if n := p.totals[i][j].Load(); n != 0 {
				if out == nil {
					out = make(map[string]uint64)
				}
				out[group+"."+reason] = n
			}
		}
	}
	return out
}

func (d *persistentDiagnostics) localStatus() *diagnosticStatus {
	s := d.status.Load()
	if s == nil {
		return nil
	}
	v := *s
	v.SharedAddressPaths = d.proxyFailures.sharedSnapshot()
	v.CompatibilityBlocks = d.proxyFailures.guardSnapshot()
	v.ProxyFailures = d.proxyFailures.snapshot()
	return &v
}
