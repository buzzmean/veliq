//go:build linux && amd64

package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
)

func TestRealSystemdFIReturnVM(t *testing.T) {
	dir := os.Getenv("VELIQ_SYSTEMD_VM_PAYLOAD")
	if dir == "" {
		t.Skip("requires isolated systemd VM")
	}
	if dir != "/run/veliq-vm" || !isFIReturnGuest() || os.Geteuid() != 0 {
		t.Fatal("refusing to alter nonfixture filesystem")
	}
	const work = "/var/lib/veliq-fi-return"
	const bin = "/opt/neexitlag/bin"
	const cred = "/etc/neexitlag/fi-return"
	const live = bin + "/relay"
	const stage = "/etc/systemd/system/"
	put := func(path string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		r, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	system := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		b, e := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("systemctl %v: %v %s", args, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	for _, p := range []string{work, bin, cred} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f := newArtifactLab(t)
	others := f.snapshotOthers()
	f.apply(f.operation("prepare", "old"))
	f.ack()
	prepared := f.version
	hold := f.transition()
	if hold == nil || hold.State != "prepared" {
		t.Fatal("real CP missing hold")
	}
	f.stop()
	for _, name := range []string{"veliq-fi-return.service", "veliq-fi-return.timer"} {
		put(stage+name, read(filepath.Join(dir, name)), 0644)
	}
	put(bin+"/fi-systemd-return", read(filepath.Join(dir, "fi-systemd-return")), 0755)
	put(live, read(f.files["new"]), 0755)
	put(work+"/old", read(f.files["old"]), 0500)
	put(work+"/old-manifest.json", f.oldManifest, 0400)
	put(work+"/new-manifest.json", f.newManifest, 0400)
	put(work+"/release-trust.json", read(f.proofTrust), 0400)
	put(cred+"/return-token", []byte(strings.Repeat("t", 32)), 0400)
	put(cred+"/witness-key", read(f.proofKey), 0400)
	var cfg struct{ CA string }
	if json.Unmarshal(read(f.config), &cfg) != nil || cfg.CA == "" {
		t.Fatal("CP CA missing")
	}
	put(work+"/cp-ca.pem", read(cfg.CA), 0400)
	put(stage+"neexitlag-relay.service", []byte("[Service]\nType=simple\nEnvironment=VELIQ_FIXTURE_SYSTEMD=1\nExecStart="+live+" -config "+f.config+"\n"), 0644)
	system("daemon-reload")
	t.Cleanup(func() { system("stop", "veliq-fi-return.timer", "veliq-fi-return.service", "neexitlag-relay.service") })
	system("start", "veliq-fi-return.timer")
	if system("show", "-p", "ActiveState", "--value", "veliq-fi-return.timer") != "active" {
		t.Fatal("timer not active")
	}
	system("start", "neexitlag-relay.service")
	f.ack()
	pid := func() uint32 {
		v, e := strconv.ParseUint(system("show", "-p", "MainPID", "--value", "neexitlag-relay.service"), 10, 32)
		if e != nil {
			t.Fatal(e)
		}
		return uint32(v)
	}
	newPID := pid()
	w, err := relayartifact.Observe(newPID, live, f.newManifest, f.releaseKeys, relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: "commit", Challenge: hold.Challenge, RegistryVersion: prepared}, "linux-amd64")
	if err != nil {
		t.Fatal("cannot attest new supervised process", err)
	}
	f.ackAfter(w.ObservedAt)
	sig, err := security.Sign(relayartifact.WitnessDomain, "witness", f.witness, w)
	if err != nil {
		t.Fatal(err)
	}
	operation, _ := security.NewID()
	f.apply(FleetRegistryChange{Operation: operation, ExpectedVersion: prepared, Artifact: &ArtifactChange{Action: "commit", Node: f.node.ID, Expected: f.old, Evidence: sig}})
	f.ack()
	committed := f.version
	// No direct invocation of return helper. Stop the new relay (no live process
	// to generate a fresh ACK) and leave a persisted due job for the real timer.
	system("stop", "neexitlag-relay.service")
	if pid() != 0 {
		t.Fatal("new relay did not stop")
	}
	job, err := json.Marshal(map[string]any{"control_url": f.server.URL, "address": f.node.Address,
		"transition": hold.ID, "witness_key_id": "witness", "due_at": time.Now().UTC().Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	put(work+"/armed.next", job, 0400)
	if err = os.Rename(work+"/armed.next", work+"/armed.json"); err != nil {
		t.Fatal(err)
	}
	t.Logf("real systemd timer active; new relay stopped after committed epoch %d", committed)
	until := time.Now().Add(80 * time.Second)
	for time.Now().Before(until) {
		m := f.read(f.node.ID)
		var version uint64
		var sha string
		var phase security.FleetPhase
		_ = json.Unmarshal(m["registry_version"], &version)
		_ = json.Unmarshal(m["artifact_sha256"], &sha)
		_ = json.Unmarshal(m["phase"], &phase)
		if version <= committed || sha != f.old.SHA256 || phase != security.FleetDrain || f.transition() != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		oldPID := pid()
		p, e := relayartifact.Observe(oldPID, live, f.oldManifest, f.releaseKeys, relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: "restore", Challenge: strings.Repeat("a", 32), RegistryVersion: version}, "linux-amd64")
		if e != nil || oldPID == 0 || oldPID == newPID || p.SHA256 != f.old.SHA256 || f.snapshotOthers() != others {
			t.Fatal("old executable or ordinary fleet state changed")
		}
		b, _ := exec.Command("journalctl", "-u", "veliq-fi-return.service", "-n", "20", "--no-pager", "-o", "cat").CombinedOutput()
		if !strings.Contains(string(b), "FI_RETURN_CONFIRMED") {
			t.Fatal("API changed but service did not report autonomous success", string(b))
		}
		t.Logf("SYSTEMD_FI_RETURN_VERIFIED epoch=%d original bytes and PID/UDP verified; cohort OFF and DE/NL unchanged", version)
		return
	}
	detail, _ := exec.Command("journalctl", "-u", "veliq-fi-return.service", "-u", "neexitlag-relay.service", "-n", "45", "--no-pager", "-o", "cat").CombinedOutput()
	t.Fatal(fmt.Sprintf("timer failed to prove old signed return: %s", detail))
}
