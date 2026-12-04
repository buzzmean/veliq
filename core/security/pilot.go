package security

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const PilotDomain = "neexitlag:isolated-pilot:v1"
const PilotAudience = "cp-isolated-pilot"
const PilotMaxTTL = 5 * time.Minute

var ErrPilot = errors.New("pilot scope unavailable")

type PilotScope struct {
	Device           string         `json:"device"`
	DeviceKey        string         `json:"device_key"`
	Node             string         `json:"node"`
	Address          string         `json:"address"`
	RelayKey         string         `json:"relay_key"`
	ServerName       string         `json:"server_name"`
	Target           netip.AddrPort `json:"target"`
	Boot             string         `json:"boot"`
	MaxBytes         uint64         `json:"max_bytes"`
	BitsPerSecond    uint64         `json:"bits_per_second"`
	FlowMilliseconds uint32         `json:"flow_milliseconds"`
}

func (s PilotScope) Valid() bool {
	hash := func(v string) bool {
		b, e := hex.DecodeString(v)
		return e == nil && len(b) == 32 && strings.ToLower(v) == v
	}
	addr, e := netip.ParseAddrPort(s.Address)
	return e == nil && addr.Port() != 0 && !addr.Addr().IsUnspecified() && !addr.Addr().IsMulticast() && addr.Addr().Zone() == "" &&
		s.Device != "" && len(s.Device) <= 128 && hash(s.DeviceKey) && FleetNodeID(s.Node) && hash(s.RelayKey) &&
		len(s.ServerName) > 0 && len(s.ServerName) <= 253 && !strings.ContainsAny(s.ServerName, "/\\:@ \t\n") &&
		s.Target.IsValid() && s.Target.Port() != 0 && s.Target.Port() != 53 && !s.Target.Addr().IsUnspecified() && !s.Target.Addr().IsMulticast() && s.Target.Addr().Zone() == "" &&
		len(s.Boot) == 32 && s.MaxBytes > 0 && s.MaxBytes <= 64*1024 && s.BitsPerSecond >= 8000 && s.BitsPerSecond <= 1000000 && s.FlowMilliseconds >= 100 && s.FlowMilliseconds <= 30000
}

type PilotGrant struct {
	Schema    int        `json:"schema"`
	ID        string     `json:"id"`
	Scope     PilotScope `json:"scope"`
	IssuedAt  time.Time  `json:"issued_at"`
	ExpiresAt time.Time  `json:"expires_at"`
}

func (g PilotGrant) Validate(now time.Time) error {
	if g.Schema != 1 || len(g.ID) != 32 || !g.Scope.Valid() || g.IssuedAt.After(now.Add(3*time.Second)) || !g.ExpiresAt.After(now) || !g.ExpiresAt.After(g.IssuedAt) || g.ExpiresAt.Sub(g.IssuedAt) > PilotMaxTTL {
		return ErrPilot
	}
	return nil
}
func VerifyPilot(keys map[string]ed25519.PublicKey, raw []byte, now time.Time) (PilotGrant, error) {
	var g PilotGrant
	if Verify(PilotDomain, keys, raw, &g) != nil || g.Validate(now) != nil {
		return PilotGrant{}, ErrPilot
	}
	return g, nil
}

// Diagnostics contain bounded stage/code identifiers, never endpoint/credential text.
type PilotError struct{ Stage, Code string }

func (e *PilotError) Error() string { return "pilot:" + e.Stage + ":" + e.Code }

const PilotCheckDomain = "neexitlag:isolated-pilot-check:v1"

type PilotCheck struct {
	Nonce string `json:"nonce"`

	ID        string    `json:"id"`
	Boot      string    `json:"boot"`
	Allowed   bool      `json:"allowed"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func VerifyPilotCheck(keys map[string]ed25519.PublicKey, raw []byte, g PilotGrant, nonce string, now time.Time) bool {
	var p PilotCheck
	return Verify(PilotCheckDomain, keys, raw, &p) == nil && p.Allowed && p.Nonce == nonce && len(nonce) == 32 && p.ID == g.ID && p.Boot == g.Scope.Boot && p.IssuedAt.Before(now.Add(3*time.Second)) && p.ExpiresAt.After(now) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= 3*time.Second && !p.ExpiresAt.After(g.ExpiresAt)
}
