//go:build linux && amd64

package controlplane

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
)

const watchdogRole = "VELIQ_REGISTRY_WATCHDOG_ROLE"

type watchdogJob struct {
	Directory, BaseURL, CA, RelayConfig string
	Node                                FleetRegistryNode
	Version                             uint64
	Old, New                            FleetArtifact
	OldManifest, NewManifest            []byte
	ReleasePublic                       string
	WitnessSeed                         string // synthetic fixture only; never logged or exported
}
type watchdogReceipt struct {
	PID     uint32
	Version uint64
	Phase   string
}

func wdWrite(dir, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wd-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func wdRead(dir, name string, result any) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	return security.Parse(data, result)
}

func TestRegistryWatchdogFixtureChild(t *testing.T) {
	role := os.Getenv(watchdogRole)
	if role == "" {
		return
	}
	dir := os.Getenv("VELIQ_REGISTRY_WATCHDOG_DIR")
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("private test directory required")
	}
	var job watchdogJob
	if wdRead(dir, "watchdog-job.json", &job) != nil || job.Directory != dir || job.Node.ID != "fixture-fi" {
		t.Fatal("invalid fixture scope")
	}
	u, err := url.Parse(job.BaseURL)
	addr, addrErr := netip.ParseAddrPort(job.Node.Address)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || addrErr != nil || addr.Addr().String() != "127.0.0.1" {
		t.Fatal("loopback only")
	}
	pub, err := security.DecodePublicKey(job.ReleasePublic)
	if err != nil {
		t.Fatal("synthetic release key invalid")
	}
	seed, err := base64.RawURLEncoding.DecodeString(job.WitnessSeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("synthetic witness key invalid")
	}
	http, err := controlclient.HTTPSClient(job.CA)
	if err != nil {
		t.Fatal("fixture HTTPS trust unavailable")
	}
	f := &artifactLab{t: t, server: &httptest.Server{URL: job.BaseURL}, http: http, node: job.Node, version: job.Version, old: job.Old, new: job.New,
		releaseKeys: map[string]ed25519.PublicKey{"release": pub}, witness: ed25519.NewKeyFromSeed(seed), oldManifest: job.OldManifest, newManifest: job.NewManifest,
		files: map[string]string{"old": filepath.Join(dir, "old"), "new": filepath.Join(dir, "new")}, config: job.RelayConfig,
		proofCLIUsed: true}
	f.returnOnly = role == "watchdog"
	if role == "operator" {
		var q FleetRegistryChange
		if wdRead(dir, "commit-request.json", &q) != nil || q.Artifact == nil || q.Artifact.Action != "commit" || q.Artifact.Node != "fixture-fi" {
			t.Fatal("commit request not scoped")
		}
		f.apply(q)
		if err := wdWrite(dir, "operator-receipt.json", watchdogReceipt{Version: f.version, Phase: "committed"}); err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	if role != "watchdog" {
		t.Fatal("invalid fixture role")
	}
	defer f.stop()
	verify := func(which string, raw []byte, expected FleetArtifact) {
		m, err := relayartifact.VerifyManifest(f.releaseKeys, raw, f.node.ID, "linux-amd64")
		if err != nil || m.Identity != relayartifact.Identity(expected) || relayartifact.VerifyFile(f.files[which], m) != nil {
			t.Fatal("retained signed fixture does not match")
		}
	}
	verify("old", f.oldManifest, f.old)
	verify("new", f.newManifest, f.new)
	if tr := f.transition(); tr == nil || tr.State != "prepared" {
		t.Fatal("hold not set before watchdog start")
	}
	f.start("new")
	if err := wdWrite(dir, "watchdog-armed.json", watchdogReceipt{PID: uint32(f.command.Process.Pid), Version: f.version, Phase: "armed"}); err != nil {
		t.Fatal(err)
	}
	// Deadline belongs solely to this process, not to the operator or the parent.
	timer := time.NewTimer(7 * time.Second)
	<-timer.C
	m := f.read(f.node.ID)
	tr := f.transition()
	var phase security.FleetPhase
	_ = json.Unmarshal(m["phase"], &phase)
	if tr == nil || (tr.State != "prepared" && tr.State != "committed") || phase != security.FleetDrain {
		t.Fatal("return blocked without verified FI hold and DRAIN")
	}
	if json.Unmarshal(m["registry_version"], &f.version) != nil {
		t.Fatal("fresh epoch missing")
	}
	verify("old", f.oldManifest, f.old)
	// f.start closes the new process before starting the retained old image.
	f.start("old")
	f.apply(f.operation("restore", "old"))
	f.ack()
	f.apply(f.operation("finish", "old"))
	f.ack()
	if err := wdWrite(dir, "watchdog-receipt.json", watchdogReceipt{PID: uint32(f.command.Process.Pid), Version: f.version, Phase: "returned"}); err != nil {
		t.Fatal(err)
	}
	// Keep the original relay alive for independent verification.
	for {
		time.Sleep(time.Hour)
	}
}

func TestFIWatchdogOwnsRegistryReturnAfterOperatorDeath(t *testing.T) {
	if os.Getenv("VELIQ_RETURN_LAB_OVERLAY") != "1" {
		t.Skip("use the dedicated loopback registry runner")
	}
	const localDB = "postgresql://veliq_lab@127.0.0.1:35437/postgres?sslmode=disable"
	if os.Getenv("VELIQ_TEST_DATABASE_URL") != localDB {
		t.Fatal("test-local database required")
	}
	f := newArtifactLab(t)
	dir := f.proofDir
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before := f.snapshotOthers()
	original, err := readFleetRow(context.Background(), f.s.DB, f.node.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(f.operation("prepare", "old"))
	f.ack()
	prepared := f.version
	f.stop()
	var relayCfg struct{ CA string }
	raw, err := os.ReadFile(f.config)
	if err != nil || json.Unmarshal(raw, &relayCfg) != nil || relayCfg.CA == "" {
		t.Fatal("fixture CA unavailable")
	}
	job := watchdogJob{Directory: dir, BaseURL: f.server.URL, CA: relayCfg.CA, RelayConfig: f.config, Node: f.node, Version: prepared, Old: f.old, New: f.new,
		OldManifest: f.oldManifest, NewManifest: f.newManifest, ReleasePublic: base64.RawURLEncoding.EncodeToString(f.releaseKeys["release"]),
		WitnessSeed: base64.RawURLEncoding.EncodeToString(f.witness.Seed())}
	if err = wdWrite(dir, "watchdog-job.json", job); err != nil {
		t.Fatal(err)
	}
	spawn := func(role string) *exec.Cmd {
		exe, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(exe, "-test.run=^TestRegistryWatchdogFixtureChild$")
		cmd.Env = append(os.Environ(), watchdogRole+"="+role, "VELIQ_REGISTRY_WATCHDOG_DIR="+dir)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		return cmd
	}
	await := func(name, want string, limit time.Duration) watchdogReceipt {
		deadline := time.Now().Add(limit)
		for time.Now().Before(deadline) {
			var r watchdogReceipt
			if wdRead(dir, name, &r) == nil && r.Phase == want {
				return r
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("did not receive %s within %v", want, limit)
		return watchdogReceipt{}
	}
	spawn("watchdog")
	armed := await("watchdog-armed.json", "armed", 9*time.Second)
	held := f.transition()
	if held == nil || held.State != "prepared" || armed.Version != prepared || armed.PID == 0 {
		t.Fatal("watchdog did not arm in prepared hold")
	}
	w, err := relayartifact.Observe(armed.PID, f.files["new"], f.newManifest, f.releaseKeys, relayartifact.Witness{
		Node: f.node.ID, Address: f.node.Address, Step: "commit", Challenge: held.Challenge, RegistryVersion: prepared}, "linux-amd64")
	if err != nil {
		t.Fatal("new executable witness failed", err)
	}
	f.ackAfter(w.ObservedAt)
	sig, err := security.Sign(relayartifact.WitnessDomain, "witness", f.witness, w)
	if err != nil {
		t.Fatal(err)
	}
	id, err := security.NewID()
	if err != nil {
		t.Fatal(err)
	}
	q := FleetRegistryChange{Operation: id, ExpectedVersion: prepared, Artifact: &ArtifactChange{Action: "commit", Node: f.node.ID, Expected: f.old, Evidence: sig}}
	if err = wdWrite(dir, "commit-request.json", q); err != nil {
		t.Fatal(err)
	}
	op := spawn("operator")
	committed := await("operator-receipt.json", "committed", 3*time.Second)
	if err = op.Process.Kill(); err != nil {
		t.Fatal("operator not alive before SIGKILL", err)
	}
	_ = op.Wait()
	if state, ok := op.ProcessState.Sys().(syscall.WaitStatus); !ok || state.Signal() != syscall.SIGKILL {
		t.Fatal("operator did not die by SIGKILL")
	}
	if tr := f.transition(); tr == nil || tr.State != "committed" || committed.Version <= prepared {
		t.Fatal("fault did not occur in committed hold")
	}
	t.Logf("operator SIGKILL after actual HTTPS commit at epoch %d; independent watchdog still armed", committed.Version)
	// Prove the FI credential cannot read DE or mutate ordinary registry state.
	req, _ := http.NewRequest("GET", f.server.URL+"/api/v1/fleet/registry?node=fixture-de", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 32))
	res, e := f.http.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("return-only token read DE: %d", res.StatusCode)
	}
	f.returnOnly = true
	outer, _ := security.NewID()
	if code, _ := f.request(FleetRegistryChange{Operation: outer, ExpectedVersion: committed.Version, Cohort: &FleetCohort{Enabled: true}}, true); code != 403 {
		t.Fatalf("return-only credential accepted cohort change: %d", code)
	}
	directFinish, _ := security.NewID()
	c := f.transition()
	newProof, e := relayartifact.Observe(armed.PID, f.files["new"], f.newManifest, f.releaseKeys,
		relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: "finish", Challenge: c.Challenge, RegistryVersion: committed.Version}, "linux-amd64")
	if e != nil {
		t.Fatal(e)
	}
	f.version = committed.Version
	f.ackAfter(newProof.ObservedAt)
	endSig, e := security.Sign(relayartifact.WitnessDomain, "witness", f.witness, newProof)
	if e != nil {
		t.Fatal(e)
	}
	if code, _ := f.request(FleetRegistryChange{Operation: directFinish, ExpectedVersion: committed.Version, Artifact: &ArtifactChange{
		Action: "finish", Node: f.node.ID, Expected: f.new, Evidence: endSig}}, true); code != 409 {
		t.Fatalf("return-only token finished new artifact: %d", code)
	}
	f.returnOnly = false
	t.Log("rollback-only credential cannot read DE, change cohort, or finish a committed new image")

	receipt := await("watchdog-receipt.json", "returned", 15*time.Second)
	m := f.read(f.node.ID)
	var version uint64
	var pin FleetArtifact
	var phase security.FleetPhase
	_ = json.Unmarshal(m["registry_version"], &version)
	_ = json.Unmarshal(m["phase"], &phase)
	_ = json.Unmarshal(m["artifact_sha256"], &pin.SHA256)
	_ = json.Unmarshal(m["source_commit"], &pin.SourceCommit)
	_ = json.Unmarshal(m["artifact_bytes"], &pin.Bytes)
	current, err := readFleetRow(context.Background(), f.s.DB, f.node.ID, false)
	if err != nil || current.Fleet == nil || current.Fleet.FleetArtifact != f.old || current.Fleet.Limits != original.Fleet.Limits {
		t.Fatal("baseline artifact or limits not restored", err)
	}
	if receipt.PID == armed.PID || version != receipt.Version || version <= committed.Version || f.transition() != nil || phase != security.FleetDrain || pin != f.old || f.snapshotOthers() != before {
		t.Fatalf("restored registry mismatch: epoch=%d phase=%s pin=%+v", version, phase, pin)
	}
	ch := strings.Repeat("a", 32)
	old, err := relayartifact.Observe(receipt.PID, f.files["old"], f.oldManifest, f.releaseKeys, relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: "restore", Challenge: ch, RegistryVersion: version}, "linux-amd64")
	if err != nil || old.SHA256 != f.old.SHA256 {
		t.Fatal("old executable and bound UDP process not verified")
	}
	t.Logf("watchdog restore+finish confirmed by HTTPS at epoch %d: exact old ELF alive, DRAIN/OFF, DE/NL and audience unchanged", version)
	// Check audit entries show that signed restore and finish were committed; no SQL mutations.
	var n int
	if err = f.s.DB.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE action='fleet.artifact.evidence'").Scan(&n); err != nil || n != 4 {
		t.Fatal(fmt.Sprintf("artifact audit count=%d, error=%v", n, err))
	}
}
