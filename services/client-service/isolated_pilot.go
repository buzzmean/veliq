package clientservice

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/security"
)

type pilotRuntime struct {
	mu      sync.Mutex
	ctx     context.Context
	cp      *controlclient.Client
	keys    map[string]ed25519.PublicKey
	tls     *tls.Config
	running bool
	status  controlclient.PilotReport
	auto    *pilotAutoArm
}

func (c *Controller) handlePilot(method string, raw json.RawMessage) (any, error) {
	p := c.isolatedPilot.Load()
	if p == nil {
		if method == "pilot.status" {
			return controlclient.PilotReport{Stage: "client", Code: "disabled"}, nil
		}
		return nil, errors.New("ISOLATED_PILOT_DISABLED")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if method == "pilot.status" {
		return p.status, nil
	}
	if method == "pilot.arm_auto" || method == "pilot.disarm_auto" {
		return p.handlePilotAutoLocked(method, raw)
	}
	var q struct {
		GrantID    string              `json:"grant_id"`
		Scope      security.PilotScope `json:"scope"`
		OriginName string              `json:"origin_name"`
	}
	if security.Parse(raw, &q) != nil || len(q.GrantID) != 32 || !q.Scope.Valid() || q.Scope.Device != p.cp.DeviceID || len(q.OriginName) == 0 || len(q.OriginName) > 253 || strings.ContainsAny(q.OriginName, "/\\:@ \t\r\n") {
		return nil, errors.New("ISOLATED_PILOT_INVALID_SCOPE")
	}
	if p.running || p.auto != nil && time.Now().Before(p.auto.expires) {
		return nil, errors.New("ISOLATED_PILOT_BUSY")
	}
	p.running = true
	p.status = controlclient.PilotReport{Stage: "client", Code: "starting"}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ctx, cancel := context.WithTimeout(p.ctx, 35*time.Second)
		defer cancel()
		report := p.cp.ProbePilot(ctx, true, q.GrantID, q.Scope, p.keys, p.tls, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: q.OriginName}, &c.fleet.budget, func(v controlclient.PilotReport) { p.mu.Lock(); p.status = v; p.mu.Unlock() })
		p.mu.Lock()
		p.status = report
		p.running = false
		p.mu.Unlock()
	}()
	return p.status, nil
}
