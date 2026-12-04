// Package relayartifact verifies an exact signed relay artifact and an independent
// point-in-time witness of the executable actually held by a running process.
package relayartifact

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/buzzmean/veliq/core/security"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const ManifestDomain = "relay-artifact"
const WitnessDomain = "relay-artifact-witness"
const MaxBytes = 32 * 1024 * 1024
const WitnessFreshness = 15 * time.Second

var ErrProof = errors.New("relay artifact verification failed")

type Identity struct {
	SourceCommit string `json:"source_commit"`
	SHA256       string `json:"artifact_sha256"`
	Bytes        uint64 `json:"artifact_bytes"`
}

func (a Identity) Valid() bool {
	c, e := hex.DecodeString(a.SourceCommit)
	h, f := hex.DecodeString(a.SHA256)
	return e == nil && f == nil && len(c) == 20 && len(h) == 32 && a.SourceCommit == strings.ToLower(a.SourceCommit) && a.SHA256 == strings.ToLower(a.SHA256) && a.Bytes > 0 && a.Bytes <= MaxBytes
}

type Manifest struct {
	Schema    int    `json:"schema"`
	Node      string `json:"node"`
	Platform  string `json:"platform"`
	Component string `json:"component"`
	Identity
}

func VerifyManifest(keys map[string]ed25519.PublicKey, raw []byte, node, platform string) (Manifest, error) {
	var m Manifest
	if security.Verify(ManifestDomain, keys, raw, &m) != nil || m.Schema != 1 || m.Component != "relay" || m.Node != node || !security.FleetNodeID(node) || m.Platform != platform || (platform != "linux-amd64" && platform != "windows-amd64") || !m.Identity.Valid() {
		return m, ErrProof
	}
	return m, nil
}
func VerifyFile(path string, m Manifest) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || uint64(st.Size()) != m.Bytes {
		return ErrProof
	}
	f, e := os.Open(path)
	if e != nil {
		return ErrProof
	}
	defer f.Close()
	return verifyOpenFile(f, m.Identity)
}
func verifyOpenFile(f *os.File, want Identity) error {
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || uint64(before.Size()) != want.Bytes {
		return ErrProof
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, int64(MaxBytes)+1))
	after, ferr := f.Stat()
	if e != nil || ferr != nil || uint64(n) != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return ErrProof
	}
	return nil
}

type Witness struct {
	Schema          int    `json:"schema"`
	Node            string `json:"node"`
	Address         string `json:"address"`
	Step            string `json:"step"`
	Challenge       string `json:"challenge"`
	RegistryVersion uint64 `json:"registry_version"`
	Identity
	PID        uint32    `json:"pid"`
	Birth      string    `json:"birth"` // exact decimal, never a floating-point timestamp
	ObservedAt time.Time `json:"observed_at"`
}

func (w Witness) Valid(now time.Time) bool {
	birth, e := strconv.ParseUint(w.Birth, 10, 64)
	return w.Schema == 1 && w.Identity.Valid() && security.FleetNodeID(w.Node) && security.FleetAddress(w.Address) && len(w.Challenge) == 32 && security.FleetNodeID(w.Challenge) && w.RegistryVersion > 0 && w.PID > 0 && e == nil && strconv.FormatUint(birth, 10) == w.Birth && w.Birth != "0" && !w.ObservedAt.IsZero() && !w.ObservedAt.After(now.Add(time.Second)) && w.ObservedAt.Add(WitnessFreshness).After(now)
}
func VerifyWitness(keys map[string]ed25519.PublicKey, raw []byte, expected Witness, now time.Time) (Witness, error) {
	var got Witness
	if security.Verify(WitnessDomain, keys, raw, &got) != nil || !got.Valid(now) || got.Node != expected.Node || got.Address != expected.Address || got.Step != expected.Step || got.Challenge != expected.Challenge || got.RegistryVersion != expected.RegistryVersion || got.Identity != expected.Identity {
		return got, ErrProof
	}
	return got, nil
}

// Observe does not accept a claimed hash or process birth. It reads the running
// executable and the retained signed file, and returns no path or secret.
// A trusted independent operator signs this observation, never the heartbeat.
func Observe(pid uint32, retainedPath string, signedManifest []byte, releaseKeys map[string]ed25519.PublicKey, scope Witness, platform string) (Witness, error) {
	m, e := VerifyManifest(releaseKeys, signedManifest, scope.Node, platform)
	if e != nil || VerifyFile(retainedPath, m) != nil {
		return Witness{}, ErrProof
	}
	image, birth, e := processImage(pid)
	if e != nil || !processOwnsEndpoint(pid, scope.Address) {
		return Witness{}, ErrProof
	}
	running, e := os.Open(image)
	if e != nil {
		return Witness{}, ErrProof
	}
	defer running.Close()
	a, e := running.Stat()
	b, f := os.Stat(retainedPath)
	if e != nil || f != nil || !os.SameFile(a, b) || verifyOpenFile(running, m.Identity) != nil {
		return Witness{}, ErrProof
	}
	image2, birth2, e := processImage(pid)
	current, statErr := os.Stat(image2)
	if e != nil || !processOwnsEndpoint(pid, scope.Address) || statErr != nil || !os.SameFile(a, current) || image2 != image || birth2 != birth {
		return Witness{}, ErrProof
	}
	scope.Schema = 1
	scope.Identity = m.Identity
	scope.PID = pid
	scope.Birth = birth
	scope.ObservedAt = time.Now().UTC()
	if !scope.Valid(scope.ObservedAt) {
		return Witness{}, ErrProof
	}
	return scope, nil
}

func ownedAddress(address string) (netip.AddrPort, bool) {
	a, e := netip.ParseAddrPort(address)
	if e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() {
		return a, false
	}
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return a, false
	}
	for _, v := range addrs {
		p, e := netip.ParsePrefix(v.String())
		if e == nil && p.Addr().Unmap() == a.Addr() {
			return a, true
		}
	}
	return a, false
}
