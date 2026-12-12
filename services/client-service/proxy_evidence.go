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

type proxyEvidence [len(proxyGroups)][len(proxyReasons)]atomic.Uint64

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
	p[proxyGroup(r.Owner)][reason].Add(1)
}

func (p *proxyEvidence) snapshot() map[string]uint64 {
	var out map[string]uint64
	for i, group := range proxyGroups {
		for j, reason := range proxyReasons {
			if n := p[i][j].Load(); n != 0 {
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
	v.ProxyFailures = d.proxyFailures.snapshot()
	return &v
}
