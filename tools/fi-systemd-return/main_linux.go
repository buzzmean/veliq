//go:build linux && amd64

// fi-systemd-return is a scoped, dormant rollback candidate. It never arms,
// enables, or publishes a pilot; an operator must stage one root-owned job.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/services/control-plane"
	"golang.org/x/sys/unix"
)

const node = "F3-FI-01"
const platform = "linux-amd64"
const dir = "/var/lib/veliq-fi-return"
const live = "/opt/neexitlag/bin/relay"
const unit = "neexitlag-relay.service"
const registryPath = "/api/v1/fleet/registry"

type job struct {
	ControlURL   string    `json:"control_url"`
	Address      string    `json:"address"`
	Transition   string    `json:"transition"`
	WitnessKeyID string    `json:"witness_key_id"`
	DueAt        time.Time `json:"due_at"`
}
type transition struct {
	ID, State, Challenge string
	Old, New             relayartifact.Identity
}
type snapshot struct {
	Version    uint64                  `json:"registry_version"`
	ID         string                  `json:"relay_id"`
	Address    string                  `json:"address"`
	Phase      security.FleetPhase     `json:"phase"`
	Applied    uint64                  `json:"applied_version"`
	Observed   time.Time               `json:"observed_at"`
	Sampled    bool                    `json:"load_sample_available"`
	Load       security.FleetResources `json:"load"`
	Transition *transition             `json:"artifact_transition"`
	relayartifact.Identity
}

func (s snapshot) scoped(j job, old, new relayartifact.Identity) bool {
	if s.ID != node || s.Address != j.Address || s.Version == 0 || s.Phase != security.FleetDrain || s.Transition == nil {
		return false
	}
	tr := s.Transition
	if tr.ID != j.Transition || tr.Old != old || tr.New != new || len(tr.Challenge) != 32 {
		return false
	}
	for _, c := range tr.Challenge {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	switch tr.State {
	case "prepared", "restored":
		return s.Identity == old
	case "committed":
		return s.Identity == new
	default:
		return false
	}
}
func (s snapshot) idle(after, now time.Time) bool {
	return s.Sampled && s.Applied == s.Version && !s.Observed.Before(after) && !s.Observed.After(now.Add(time.Second)) && s.Observed.Add(security.FleetFreshness).After(now) && s.Load == (security.FleetResources{})
}

type api struct {
	url, token string
	http       *http.Client
}

func (a api) request(ctx context.Context, method string, payload any, v any) error {
	data, e := json.Marshal(payload)
	if e != nil {
		return e
	}
	target := a.url + registryPath
	var body io.Reader
	if method == http.MethodGet {
		if _, all := v.(*cohortStatus); !all {
			target += "?node=" + node
		}
	} else {
		body = bytes.NewReader(data)
	}
	req, e := http.NewRequestWithContext(ctx, method, target, body)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	res, e := a.http.Do(req)
	if e != nil {
		return errors.New("registry unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("registry status %d", res.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, security.MaxDocument+1))
	if e != nil || len(raw) > security.MaxDocument || json.Unmarshal(raw, v) != nil {
		return errors.New("registry response invalid")
	}
	return nil
}

type cohortStatus struct {
	Version uint64 `json:"registry_version"`
	Enabled bool   `json:"cohort_enabled"`
}

func (a api) cohortOff(ctx context.Context, version uint64) bool {
	var c cohortStatus
	return a.request(ctx, http.MethodGet, nil, &c) == nil && c.Version == version && !c.Enabled
}
func (a api) get(ctx context.Context) (snapshot, error) {
	var s snapshot
	e := a.request(ctx, http.MethodGet, nil, &s)
	return s, e
}
func protected(path string, max int64) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	var owner unix.Stat_t
	if e != nil || unix.Fstat(int(f.Fd()), &owner) != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || owner.Uid != 0 || st.Size() > max {
		return nil, errors.New("protected file required")
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(raw)) > max {
		return nil, errors.New("file too large")
	}
	return raw, e
}
func readCredentials() (string, ed25519.PrivateKey, error) {
	d := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(d) || !strings.HasPrefix(d, "/run/credentials/") {
		return "", nil, errors.New("systemd credentials required")
	}
	tok, e := protected(filepath.Join(d, "return-token"), 4096)
	if e != nil {
		return "", nil, e
	}
	token := strings.TrimSpace(string(tok))
	if len(token) < 32 || len(token) > 256 || strings.ContainsAny(token, "\r\n\x00") {
		return "", nil, errors.New("registry credential invalid")
	}
	raw, e := protected(filepath.Join(d, "witness-key"), 8192)
	if e != nil {
		return "", nil, e
	}
	p, _ := pem.Decode(raw)
	if p == nil || p.Type != "PRIVATE KEY" {
		return "", nil, errors.New("invalid witness credential")
	}
	k, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return "", nil, e
	}
	private, ok := k.(ed25519.PrivateKey)
	if !ok {
		return "", nil, errors.New("wrong witness key type")
	}
	return token, private, nil
}
func shaIdentity(path string, old, new relayartifact.Manifest) string {
	if relayartifact.VerifyFile(path, old) == nil {
		return "old"
	}
	if relayartifact.VerifyFile(path, new) == nil {
		return "new"
	}
	return ""
}

// restartVerifiedOld is the final local guard, after checking the registry again.
// An earlier old/new match does not authorize restarting bytes that changed
// during the install/observation gap.
func restartVerifiedOld(path string, old relayartifact.Manifest, restart func() error) error {
	if relayartifact.VerifyFile(path, old) != nil {
		return errors.New("BINARY_DRIFT_BEFORE_RESTART; FI hold retained")
	}
	if err := restart(); err != nil {
		return errors.New("relay restart failed; hold retained")
	}
	return nil
}

func pid(ctx context.Context) (uint32, error) {
	b, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--value", unit).Output()
	p, parse := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if e != nil || parse != nil || p == 0 {
		return 0, errors.New("relay service PID unavailable")
	}
	return uint32(p), nil
}
func knownStopped(raw string) bool {
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || props[k] != "" {
			return false
		}
		props[k] = v
	}
	return len(props) == 2 && props["MainPID"] == "0" && (props["ActiveState"] == "inactive" || props["ActiveState"] == "failed")
}
func unitIsStopped(ctx context.Context) bool {
	raw, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--property=ActiveState", unit).Output()
	return e == nil && knownStopped(string(raw))
}
func mayRestoreLocal(ctx context.Context, s snapshot) bool {
	// A crashed relay cannot send an idle ACK. Permit replacing only the
	// physical bytes of its positively stopped unit. Registry hold is not
	// removed until the restored process supplies a fresh ACK.
	return s.idle(time.Time{}, time.Now()) || unitIsStopped(ctx)
}
func observe(ctx context.Context, raw []byte, keys map[string]ed25519.PublicKey, j job, s snapshot, step string) (relayartifact.Witness, error) {
	p, e := pid(ctx)
	if e != nil {
		return relayartifact.Witness{}, e
	}
	challenge := j.Transition
	if s.Transition != nil {
		challenge = s.Transition.Challenge
	}
	return relayartifact.Observe(p, live, raw, keys, relayartifact.Witness{Node: node, Address: j.Address, Step: step, Challenge: challenge, RegistryVersion: s.Version}, platform)
}
func installOld(old relayartifact.Manifest) error {
	st, e := os.Lstat(filepath.Dir(live))
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return errors.New("protected relay binary directory required")
	}
	var owner unix.Stat_t
	if unix.Lstat(filepath.Dir(live), &owner) != nil || owner.Uid != 0 {
		return errors.New("root-owned relay binary directory required")
	}

	src, e := protected(filepath.Join(dir, "old"), relayartifact.MaxBytes)
	if e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(live))
	if e != nil {
		return e
	}
	defer d.Close()
	f, e := os.CreateTemp(filepath.Dir(live), ".fi-return-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(src); e == nil {
		e = f.Chmod(0755)
	}
	if e == nil {
		e = f.Sync()
	}
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		return e
	}
	if e = relayartifact.VerifyFile(f.Name(), old); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), live); e != nil {
		return e
	}
	return d.Sync()
}
func validateJob(j job) error {
	u, e := url.Parse(j.ControlURL)
	a, ae := netip.ParseAddrPort(j.Address)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || ae != nil || !a.Addr().Is4() || a.Port() == 0 || j.DueAt.IsZero() || len(j.Transition) != 32 || len(j.WitnessKeyID) > 128 || j.WitnessKeyID == "" {
		return errors.New("invalid FI return job")
	}
	for _, c := range j.Transition {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return errors.New("invalid transition ID")
		}
	}
	return nil
}
func run(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("systemd root service required")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errors.New("private state directory required")
	}
	var owner unix.Stat_t
	if unix.Lstat(dir, &owner) != nil || owner.Uid != 0 {
		return errors.New("root-owned state directory required")
	}
	lock, e := os.OpenFile(filepath.Join(dir, "return.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return errors.New("another FI return attempt is active")
	}
	raw, e := protected(filepath.Join(dir, "armed.json"), security.MaxDocument)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var j job
	if security.Parse(raw, &j) != nil || validateJob(j) != nil {
		return errors.New("invalid FI return job")
	}
	if time.Now().Before(j.DueAt) {
		return nil
	}
	trust, e := protected(filepath.Join(dir, "release-trust.json"), security.MaxDocument)
	if e != nil {
		return e
	}
	var enc map[string]string
	if security.Parse(trust, &enc) != nil || len(enc) == 0 {
		return errors.New("invalid release trust")
	}
	keys := map[string]ed25519.PublicKey{}
	for k, v := range enc {
		pub, e := security.DecodePublicKey(v)
		if e != nil {
			return e
		}
		keys[k] = pub
	}
	signedOld, e := protected(filepath.Join(dir, "old-manifest.json"), security.MaxDocument)
	if e != nil {
		return e
	}
	signedNew, e := protected(filepath.Join(dir, "new-manifest.json"), security.MaxDocument)
	if e != nil {
		return e
	}
	old, e := relayartifact.VerifyManifest(keys, signedOld, node, platform)
	if e != nil {
		return e
	}
	newer, e := relayartifact.VerifyManifest(keys, signedNew, node, platform)
	if e != nil || old.Identity == newer.Identity {
		return errors.New("invalid distinct signed relay manifests")
	}
	if e = relayartifact.VerifyFile(filepath.Join(dir, "old"), old); e != nil {
		return e
	}
	token, witness, e := readCredentials()
	if e != nil {
		return e
	}
	httpClient, e := controlclient.HTTPSClient(filepath.Join(dir, "cp-ca.pem"))
	if e != nil {
		return e
	}
	httpClient.Timeout = 4 * time.Second
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }
	a := api{j.ControlURL, token, httpClient}
	s, e := a.get(ctx)
	if e != nil {
		return e
	}
	if s.Transition == nil && s.ID == node && s.Address == j.Address && s.Phase == security.FleetDrain && s.Identity == old.Identity {
		if _, e = observe(ctx, signedOld, keys, j, s, "restore"); e != nil {
			return e
		}
		return nil // No mutation outside the original hold. Operator archives the armed job after verification.
	}
	if !s.scoped(j, old.Identity, newer.Identity) || !mayRestoreLocal(ctx, s) || !a.cohortOff(ctx, s.Version) {
		return errors.New("matching DRAIN/OFF hold and idle ACK or positively stopped service required")
	}
	confirmed, e := a.get(ctx)
	if e != nil || confirmed.Version != s.Version || !confirmed.scoped(j, old.Identity, newer.Identity) || !mayRestoreLocal(ctx, confirmed) {
		return errors.New("hold changed before local restore")
	}
	switch shaIdentity(live, old, newer) {
	case "new":
		if e = installOld(old); e != nil {
			return e
		}
	case "old":
	default:
		return errors.New("BINARY_DRIFT_UNRECOGNIZED_INSTALLED; FI hold retained")
	}
	if _, e = observe(ctx, signedOld, keys, j, s, "restore"); e != nil {
		confirmed, e := a.get(ctx)
		if e != nil || confirmed.Version != s.Version || !confirmed.scoped(j, old.Identity, newer.Identity) ||
			!mayRestoreLocal(ctx, confirmed) || !a.cohortOff(ctx, confirmed.Version) {
			return errors.New("matching DRAIN/OFF hold and idle ACK or positively stopped service required before relay restart")
		}
		if e = restartVerifiedOld(live, old, func() error {
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "restart", unit).Run()
		}); e != nil {
			return e
		}
	}
	for _, step := range []string{"restore", "finish"} {
		s, e = a.get(ctx)
		if e != nil {
			return e
		}
		if !s.scoped(j, old.Identity, newer.Identity) {
			return errors.New("matching hold changed")
		}
		if step == "restore" && s.Transition.State == "restored" {
			continue
		}
		if step == "finish" && s.Transition.State != "restored" {
			return errors.New("finish requires verified restore")
		}
		w, e := observe(ctx, signedOld, keys, j, s, step)
		if e != nil {
			return e
		}
		for !s.idle(w.ObservedAt, time.Now()) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
			next, e := a.get(ctx)
			if e != nil {
				return e
			}
			if !next.scoped(j, old.Identity, newer.Identity) || next.Version != s.Version || !time.Now().Before(w.ObservedAt.Add(relayartifact.WitnessFreshness)) {
				return errors.New("fresh witness/ACK unavailable; retry with new evidence")
			}
			s = next
		}
		sig, e := security.Sign(relayartifact.WitnessDomain, j.WitnessKeyID, witness, w)
		if e != nil {
			return e
		}
		op, e := security.NewID()
		if e != nil {
			return e
		}
		q := controlplane.FleetRegistryChange{Operation: op, ExpectedVersion: s.Version, Artifact: &controlplane.ArtifactChange{Action: step, Node: node, Expected: controlplane.FleetArtifact(s.Identity), Evidence: sig}}
		var receipt snapshot
		if e = a.request(ctx, http.MethodPost, q, &receipt); e != nil {
			return e
		}
		if receipt.Version <= s.Version {
			return errors.New("new registry epoch not confirmed")
		}
	}
	s, e = a.get(ctx)
	if e != nil || s.Transition != nil || s.ID != node || s.Address != j.Address || s.Phase != security.FleetDrain || s.Identity != old.Identity || !a.cohortOff(ctx, s.Version) {
		return errors.New("final exact old DRAIN/OFF state not confirmed")
	}
	fmt.Println("FI_RETURN_CONFIRMED")
	return nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
