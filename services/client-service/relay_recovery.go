package clientservice

import (
	"strings"
	"time"

	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
)

// recoveryTCP is reached only for new mandatory implicit flows. An origin
// refusal, a stale echo or a high RTT is never proof of a dead transport.
// Let the normal provider choose and recover its pair whenever either
// session is alive. Only a separate, authenticated live pool may take over.
func (c *Controller) recoveryTCP(f routing.Flow, selected routing.Route, provider routing.Relay) (string, string) {
	if selected.RelayID != "VPS-01" || f.GameAntiLoss || f.ResumeGame || c.fleet.Enabled() {
		return "", ""
	}
	switch p := provider.(type) {
	case *primaryRelayProvider:
		if p.primary != nil && p.primary.Healthy() || p.standby != nil && p.standby.Healthy() {
			return "", ""
		}
	case interface{ Healthy() bool }:
		if p.Healthy() {
			return "", ""
		}
	case nil:
		// The signed registry can retire both members of the old pair.
	default:
		return "", ""
	}
	p, ok := c.Profiles.Get(f.ApplicationID)
	if !ok {
		p, ok = discoveryProfileForPath(f.ProcessPath)
	}
	if !ok || p.ID != f.ApplicationID || p.Mode != profiles.Auto || p.Trial != nil || p.RelayID != "" ||
		(!automaticRelayAllowed(p) && !automaticApplication(p)) || !c.activationNetworkAllowed() {
		return "", ""
	}
	host := strings.TrimSuffix(strings.ToLower(f.OriginDomain), ".")
	for _, node := range c.relayCandidates(f.Network) {
		if node.id == selected.RelayID || node.id == primaryRelayID {
			continue
		}
		c.mu.Lock()
		source := c.acceptanceRelays[node.id]
		c.mu.Unlock()
		if source.address != node.address || !sessionConnected(source.session) {
			continue
		}
		if _, ok := c.forceRelayCooldown.ready(f.Network, host, node, "", time.Now()); ok {
			return node.id, node.address
		}
	}
	return "", ""
}
