package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func pilotFixtureGrant() PilotGrant {
	now := time.Now().UTC()
	return PilotGrant{Schema: 1, ID: strings.Repeat("a", 32), Scope: PilotScope{Device: "synthetic-pc7", DeviceKey: strings.Repeat("b", 64), Node: "fixture-fi", Address: "127.0.0.1:12345", RelayKey: strings.Repeat("c", 64), ServerName: "fixture-fi.invalid", Target: netip.MustParseAddrPort("127.0.0.1:23456"), Boot: strings.Repeat("d", 32), MaxBytes: 65536, BitsPerSecond: 1000000, FlowMilliseconds: 3000}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
}
func TestPilotSignedScopeAndExpiry(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]ed25519.PublicKey{"fixture": pub}
	g := pilotFixtureGrant()
	raw, e := Sign(PilotDomain, "fixture", key, g)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyPilot(keys, raw, g.IssuedAt); e != nil {
		t.Fatal(e)
	}
	for _, at := range []time.Time{g.ExpiresAt, g.ExpiresAt.Add(time.Nanosecond), g.IssuedAt.Add(-4 * time.Second)} {
		if _, e = VerifyPilot(keys, raw, at); e == nil {
			t.Fatal("invalid time admitted")
		}
	}
	wrong, _ := Sign("ticket", "fixture", key, g)
	if _, e = VerifyPilot(keys, wrong, g.IssuedAt); e == nil {
		t.Fatal("wrong signature domain admitted")
	}
	for _, mutate := range []func(*PilotGrant){func(p *PilotGrant) { p.Scope.MaxBytes++ }, func(p *PilotGrant) { p.ExpiresAt = p.IssuedAt.Add(PilotMaxTTL + time.Second) }, func(p *PilotGrant) { p.Scope.BitsPerSecond = 0 }, func(p *PilotGrant) { p.Scope.Target = netip.MustParseAddrPort("127.0.0.1:53") }, func(p *PilotGrant) { p.Scope.DeviceKey = "invalid" }} {
		bad := g
		mutate(&bad)
		if bad.Validate(g.IssuedAt) == nil {
			t.Fatal("invalid bounded scope admitted")
		}
	}
}

func TestPilotCurrentStateCheckIsFreshAndRequestBound(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]ed25519.PublicKey{"fixture": pub}
	g := pilotFixtureGrant()
	now := g.IssuedAt
	nonce := strings.Repeat("1", 32)
	p := PilotCheck{Nonce: nonce, ID: g.ID, Boot: g.Scope.Boot, Allowed: true, IssuedAt: now, ExpiresAt: now.Add(3 * time.Second)}
	raw, e := Sign(PilotCheckDomain, "fixture", key, p)
	if e != nil {
		t.Fatal(e)
	}
	if !VerifyPilotCheck(keys, raw, g, nonce, now) {
		t.Fatal("valid current check denied")
	}
	if VerifyPilotCheck(keys, raw, g, strings.Repeat("2", 32), now) {
		t.Fatal("replayed another request's current-state response")
	}
	if VerifyPilotCheck(keys, raw, g, nonce, p.ExpiresAt) {
		t.Fatal("expired current-state response accepted")
	}
	p.Allowed = false
	raw, _ = Sign(PilotCheckDomain, "fixture", key, p)
	if VerifyPilotCheck(keys, raw, g, nonce, now) {
		t.Fatal("signed denial accepted")
	}
}
