package controlclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"github.com/buzzmean/veliq/core/security"
	"time"
)

func (c *Client) PilotTicket(ctx context.Context, enabled bool, id string) ([]byte, error) {
	if !enabled {
		return nil, &security.PilotError{Stage: "issuer", Code: "disabled"}
	}
	if len(c.DeviceKey) != ed25519.PrivateKeySize {
		return nil, &security.PilotError{Stage: "issuer", Code: "identity_unavailable"}
	}
	p, e := security.NewProof(c.DeviceID, security.PilotAudience, c.DeviceKey, time.Now())
	if e != nil {
		return nil, &security.PilotError{Stage: "issuer", Code: "proof_failed"}
	}
	raw, e := c.request(ctx, "POST", "/api/v1/fleet/pilot/ticket", struct {
		Proof   security.Proof `json:"proof"`
		GrantID string         `json:"grant_id"`
	}{p, id}, "")
	if e != nil {
		return nil, &security.PilotError{Stage: "issuer", Code: "request_denied_or_unavailable"}
	}
	return raw, nil
}

// CheckPilot fetches signed current-state authorization. It is not a bearer grant
// issuance endpoint and cannot enable a cohort or acquire a transport resource.
func (c *Client) CheckPilot(ctx context.Context, raw []byte, nonce string) ([]byte, error) {
	out, e := c.request(ctx, "POST", "/api/v1/fleet/pilot/check", struct {
		Grant json.RawMessage `json:"grant"`
		Nonce string          `json:"nonce"`
	}{raw, nonce}, "")
	if e != nil {
		return nil, &security.PilotError{Stage: "current_admission", Code: "denied_or_unavailable"}
	}
	return out, nil
}
