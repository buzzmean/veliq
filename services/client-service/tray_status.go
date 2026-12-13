package clientservice

import "time"

// Hidden windows need neither the flow table nor a browser preparation pass.
func (c *Controller) trayStatus() string {
	c.mu.Lock()
	enabled, remote := c.enabled, c.ControlPlaneURL != ""
	c.mu.Unlock()
	if !enabled {
		return "off"
	}
	if c.antiCheat != nil && c.antiCheat.view.Load().Suspended {
		if c.activationNetworkAllowed() && c.ownerProxyReadyDuringPause(time.Now()) {
			return "partial"
		}
		return "paused"
	}
	if !c.Demo && (c.Backend == nil || !c.Backend.Status().Ready) {
		return "starting"
	}
	if remote && !c.relayConnected() {
		return "disconnected"
	}
	return "on"
}
