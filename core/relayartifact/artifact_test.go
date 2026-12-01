package relayartifact

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/buzzmean/veliq/core/security"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignedRelayArtifactAndWitnessBounds(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]ed25519.PublicKey{"fixture": pub}
	b := []byte("owned synthetic artifact")
	hash := sha256.Sum256(b)
	m := Manifest{Schema: 1, Node: "fixture-fi", Platform: "linux-amd64", Component: "relay", Identity: Identity{strings.Repeat("a", 40), hex.EncodeToString(hash[:]), uint64(len(b))}}
	raw, _ := security.Sign(ManifestDomain, "fixture", key, m)
	if _, e := VerifyManifest(keys, raw, m.Node, m.Platform); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "artifact")
	_ = os.WriteFile(path, b, 0600)
	if VerifyFile(path, m) != nil {
		t.Fatal("real file rejected")
	}
	for _, name := range []string{"DE", "platform", "tampered", "wrong-domain", "truncated", "size", "component"} {
		t.Run(name, func(t *testing.T) {
			bad := m
			r := raw
			node, platform := m.Node, m.Platform
			switch name {
			case "DE":
				node = "fixture-de"
			case "platform":
				platform = "windows-amd64"
			case "tampered":
				bad.SHA256 = strings.Repeat("b", 64)
			case "wrong-domain":
				r, _ = security.Sign("ticket", "fixture", key, m)
			case "truncated":
				r = r[:len(r)-2]
			case "size":
				bad.Bytes = MaxBytes + 1
				r, _ = security.Sign(ManifestDomain, "fixture", key, bad)
			case "component":
				bad.Component = "setup"
				r, _ = security.Sign(ManifestDomain, "fixture", key, bad)
			}
			if name == "tampered" {
				if VerifyFile(path, bad) == nil {
					t.Fatal("wrong bytes accepted")
				}
				return
			}
			if _, e := VerifyManifest(keys, r, node, platform); e == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	w := Witness{Schema: 1, Node: m.Node, Address: "127.0.0.1:4433", Step: "commit", Challenge: strings.Repeat("c", 32), RegistryVersion: 42, Identity: m.Identity, PID: 1, Birth: "123456789012345678", ObservedAt: time.Now()}
	signed, _ := security.Sign(WitnessDomain, "fixture", key, w)
	if _, e := VerifyWitness(keys, signed, w, time.Now()); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"expiry", "future", "node", "hash", "step", "nonce", "epoch", "signature"} {
		t.Run(name, func(t *testing.T) {
			x := w
			now := time.Now()
			r := signed
			switch name {
			case "expiry":
				now = w.ObservedAt.Add(WitnessFreshness)
			case "future":
				now = w.ObservedAt.Add(-2 * time.Second)
			case "node":
				x.Node = "fixture-de"
			case "hash":
				x.SHA256 = strings.Repeat("b", 64)
			case "step":
				x.Step = "restore"
			case "nonce":
				x.Challenge = strings.Repeat("d", 32)
			case "epoch":
				x.RegistryVersion++
			case "signature":
				_, other, _ := ed25519.GenerateKey(rand.Reader)
				r, _ = security.Sign(WitnessDomain, "fixture", other, w)
			}
			if _, e := VerifyWitness(keys, r, x, now); e == nil {
				t.Fatal("stale/forwarded witness accepted")
			}
		})
	}
	_ = os.WriteFile(path, append(b, 'x'), 0600)
	if VerifyFile(path, m) == nil {
		t.Fatal("modified retained file accepted")
	}
}
