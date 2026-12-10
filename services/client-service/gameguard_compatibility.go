package clientservice

import (
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

const gameGuardCompatibilityReason = "GAMEGUARD_COMPATIBILITY_DIRECT"

func gameGuardTrigger(name string) bool {
	switch exeName(name) {
	case "ggsvc.exe", "gameguard.exe", "gamemon.des", "gamemon64.des", "gameguard-scm":
		return true
	}
	return false
}

func gameGuardProtected(name string) bool {
	return exeName(name) == "cs2.exe" || gameGuardTrigger(name)
}

func (c *Controller) gameGuardCompatibilityActive() bool {
	return c.antiCheat != nil && c.antiCheat.view.Load().GameGuard
}

// This immediate gate prevents new local/relay plans while the asynchronous
// capture stop completes. Only confirmed driver_unloaded proves no capture.
func (c *Controller) gameGuardDecision(id wp.ProcessIdentity) (wp.Decision, bool) {
	if !c.gameGuardCompatibilityActive() || !gameGuardProtected(id.Path) {
		return wp.Decision{}, false
	}
	return wp.Decision{Flow: routing.Flow{PinnedPolicy: &routing.Policy{}}, Policy: flowpolicy.Result{Action: flowpolicy.Direct, Source: "gameguard_compatibility", Reason: gameGuardCompatibilityReason}}, true
}
