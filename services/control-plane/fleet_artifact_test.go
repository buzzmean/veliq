package controlplane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type artifactLab struct {
	returnOnly                                bool
	current                                   atomic.Pointer[API]
	t                                         *testing.T
	s                                         *Store
	api                                       *API
	server                                    *httptest.Server
	http                                      *http.Client
	release, witness                          ed25519.PrivateKey
	releaseKeys                               map[string]ed25519.PublicKey
	old, new                                  FleetArtifact
	oldManifest, newManifest                  []byte
	files                                     map[string]string
	node                                      FleetRegistryNode
	version                                   uint64
	command                                   *exec.Cmd
	input                                     io.WriteCloser
	config                                    string
	proofTool, proofTrust, proofKey, proofDir string
	proofCLIUsed                              bool
}

func (f *artifactLab) request(q FleetRegistryChange, auth bool) (int, uint64) {
	f.t.Helper()
	raw, _ := json.Marshal(q)
	req, _ := http.NewRequest("POST", f.server.URL+"/api/v1/fleet/registry", bytes.NewReader(raw))
	if auth {
		keyByte := "r"
		if f.returnOnly {
			keyByte = "t"
		}
		req.Header.Set("Authorization", "Bearer "+strings.Repeat(keyByte, 32))
	}
	res, e := f.http.Do(req)
	if e != nil {
		f.t.Fatal("registry request failed")
	}
	defer res.Body.Close()
	var v struct {
		Version uint64 `json:"registry_version"`
		Error   string `json:"error"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	if q.Artifact != nil && res.StatusCode != 200 {
		f.t.Logf("artifact denied stage=%s", v.Error)
	}
	return res.StatusCode, v.Version
}
func (f *artifactLab) change(cohort *FleetCohort, node *FleetRegistryNode) {
	f.t.Helper()
	id, _ := security.NewID()
	st, v := f.request(FleetRegistryChange{Operation: id, ExpectedVersion: f.version, Cohort: cohort, Node: node}, true)
	if st != 200 || v <= f.version {
		f.t.Fatalf("ordinary API setup rejected status=%d", st)
	}
	f.version = v
}
func (f *artifactLab) read(node string) map[string]json.RawMessage {
	f.t.Helper()
	req, _ := http.NewRequest("GET", f.server.URL+"/api/v1/fleet/registry?node="+node, nil)
	keyByte := "r"
	if f.returnOnly {
		keyByte = "t"
	}
	req.Header.Set("Authorization", "Bearer "+strings.Repeat(keyByte, 32))
	res, e := f.http.Do(req)
	if e != nil {
		f.t.Fatal("registry read failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		f.t.Fatal("registry read rejected")
	}
	var out map[string]json.RawMessage
	if json.NewDecoder(res.Body).Decode(&out) != nil {
		f.t.Fatal("registry read invalid")
	}
	return out
}
func (f *artifactLab) transition() *artifactTransition {
	f.t.Helper()
	var out *artifactTransition
	_ = json.Unmarshal(f.read(f.node.ID)["artifact_transition"], &out)
	return out
}
func (f *artifactLab) ack() { f.ackAfter(time.Time{}) }
func (f *artifactLab) ackAfter(after time.Time) {
	f.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		m := f.read(f.node.ID)
		var sampled bool
		_ = json.Unmarshal(m["load_sample_available"], &sampled)
		var v uint64
		var at time.Time
		var load security.FleetResources
		_ = json.Unmarshal(m["applied_version"], &v)
		_ = json.Unmarshal(m["observed_at"], &at)
		_ = json.Unmarshal(m["load"], &load)
		if sampled && !at.Before(after) && v == f.version && !at.IsZero() && at.Add(3*time.Second).After(time.Now()) && load == (security.FleetResources{}) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatal("fresh actual relay ACK/zero load missing")
}
func (f *artifactLab) stop() {
	if f.command == nil {
		return
	}
	_ = f.input.Close()
	done := make(chan error, 1)
	go func() { done <- f.command.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = f.command.Process.Kill()
		<-done
		f.t.Error("owned relay fixture failed graceful stop")
	}
	f.command = nil
}
func (f *artifactLab) start(which string) {
	f.t.Helper()
	f.stop()
	cmd := exec.Command(f.files[which], "-config", f.config)
	in, e := cmd.StdinPipe()
	if e != nil {
		f.t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		f.t.Fatal(e)
	}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	started := time.Now()
	if cmd.Start() != nil {
		f.t.Fatal("owned relay start failed")
	}
	f.command = cmd
	f.input = in
	ready := make(chan bool, 1)
	go func() { s := bufio.NewScanner(out); ready <- s.Scan() }()
	select {
	case ok := <-ready:
		if !ok {
			f.stop()
			f.t.Fatalf("relay fixture readiness missing: %s", diagnostic.String())
		}
	case <-time.After(5 * time.Second):
		f.t.Fatal("relay fixture readiness timeout")
	}
	f.ackAfter(started)
}
func (f *artifactLab) proof(action, operation, which string) json.RawMessage {
	f.t.Helper()
	challenge := operation
	if action != "prepare" {
		tr := f.transition()
		if tr == nil {
			f.t.Fatal("hold absent")
		}
		challenge = tr.Challenge
	}
	raw := f.oldManifest
	if which == "new" {
		raw = f.newManifest
	}
	w, e := relayartifact.Observe(uint32(f.command.Process.Pid), f.files[which], raw, f.releaseKeys, relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: action, Challenge: challenge, RegistryVersion: f.version}, runtime.GOOS+"-amd64")
	if e != nil {
		f.t.Fatal("running file witness rejected")
	}
	f.ackAfter(w.ObservedAt)
	if runtime.GOOS == "linux" && !f.proofCLIUsed {
		f.proofCLIUsed = true
		manifestPath := filepath.Join(f.proofDir, "cli-manifest.json")
		outPath := filepath.Join(f.proofDir, "cli-witness.json")
		if os.WriteFile(manifestPath, raw, 0600) != nil {
			f.t.Fatal("fixture manifest write failed")
		}
		command := exec.Command(f.proofTool, "-manifest", manifestPath, "-release-trust", f.proofTrust, "-artifact", f.files[which], "-witness-key", f.proofKey, "-key-id", "witness", "-node", f.node.ID, "-address", f.node.Address, "-step", action, "-challenge", challenge, "-registry-version", fmt.Sprint(f.version), "-pid", fmt.Sprint(f.command.Process.Pid), "-out", outPath)
		if command.Run() != nil {
			f.t.Fatal("actual witness CLI failed")
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			f.t.Fatal(err)
		}
		var observed relayartifact.Witness
		if security.Verify(relayartifact.WitnessDomain, map[string]ed25519.PublicKey{"witness": f.witness.Public().(ed25519.PublicKey)}, data, &observed) != nil {
			f.t.Fatal("CLI witness signature failed")
		}
		f.ackAfter(observed.ObservedAt)
		if exec.Command(command.Path, command.Args[1:]...).Run() == nil {
			f.t.Fatal("CLI overwrote existing proof")
		}
		return data
	}
	b, e := security.Sign(relayartifact.WitnessDomain, "witness", f.witness, w)
	if e != nil {
		f.t.Fatal(e)
	}
	return b
}
func (f *artifactLab) operation(action, which string) FleetRegistryChange {
	id, _ := security.NewID()
	current := f.old
	if tr := f.transition(); tr != nil && tr.State == "committed" {
		current = f.new
	}
	q := FleetRegistryChange{Operation: id, ExpectedVersion: f.version, Artifact: &ArtifactChange{Action: action, Node: f.node.ID, Expected: current}}
	if action == "prepare" {
		q.Artifact.OldManifest = f.oldManifest
		q.Artifact.NewManifest = f.newManifest
	}
	q.Artifact.Evidence = f.proof(action, id, which)
	return q
}
func (f *artifactLab) apply(q FleetRegistryChange) {
	f.t.Helper()
	st, v := f.request(q, true)
	if st != 200 || v <= f.version {
		f.t.Fatalf("artifact %s status=%d", q.Artifact.Action, st)
	}
	f.version = v
}
func (f *artifactLab) snapshotOthers() string {
	f.t.Helper()
	var out []string
	for _, id := range []string{"fixture-de", "fixture-nl"} {
		m := f.read(id)
		// The legacy GET intentionally omits limits. Compare the complete retained
		// metadata with a read-only query as well; never infer limits from a label.
		row, err := readFleetRow(context.Background(), f.s.DB, id, false)
		if err != nil {
			f.t.Fatal(err)
		}
		retained, _ := json.Marshal(row.Fleet)
		m["retained_full_metadata"] = retained
		delete(m, "registry_version")
		b, _ := json.Marshal(m)
		out = append(out, string(b))
	}
	// Read the original audience through the normal store query; no DB writes.
	c, e := readFleetCohort(context.Background(), f.s.DB)
	if e != nil {
		f.t.Fatal(e)
	}
	b, _ := json.Marshal(c)
	out = append(out, string(b))
	return strings.Join(out, "|")
}
func newArtifactLab(t *testing.T) *artifactLab {
	t.Helper()
	f := &artifactLab{t: t, s: codeStore(t), files: map[string]string{}}
	labNode := "fixture-fi"
	vmPayload := os.Getenv("VELIQ_SYSTEMD_VM_PAYLOAD")
	if vmPayload != "" {
		if !isFIReturnGuest() || vmPayload != "/run/veliq-vm" {
			t.Fatal("systemd VM payload refused outside the isolated guest")
		}
		labNode = "F3-FI-01"
	}

	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	rp, rk, _ := ed25519.GenerateKey(rand.Reader)
	wp, wk, _ := ed25519.GenerateKey(rand.Reader)
	f.release = rk
	f.witness = wk
	f.releaseKeys = map[string]ed25519.PublicKey{"release": rp}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "owned artifact fixture CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	certBytes, e := x509.CreateCertificate(rand.Reader, ca, ca, signing.Public(), signing)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ = x509.ParseCertificate(certBytes)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	leafBytes, e := x509.CreateCertificate(rand.Reader, leaf, ca, signing.Public(), signing)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	f.proofDir = root
	put := func(n string, b []byte) string {
		p := filepath.Join(root, n)
		if os.WriteFile(p, b, 0600) != nil {
			t.Fatal("fixture file write failed")
		}
		return p
	}
	keyBytes, _ := x509.MarshalPKCS8PrivateKey(signing)
	caFile := put("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes}))
	serverFile := put("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafBytes}))
	keyFile := put("server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}))
	returnToken := ""
	if runtime.GOOS == "linux" {
		returnToken = strings.Repeat("t", 32)
	}
	f.api, e = New(f.s, Settings{IsolatedPilot: true, PilotNode: labNode, PilotDevice: "synthetic-probe", PilotTarget: netip.MustParseAddrPort("127.0.0.1:443"), ArtifactTransitions: true, ArtifactNode: labNode, ArtifactPlatform: runtime.GOOS + "-amd64", ArtifactReleaseKeys: f.releaseKeys, ArtifactWitnessKeys: map[string]ed25519.PublicKey{"witness": wp}, ArtifactReturnToken: returnToken, AdminToken: strings.Repeat("a", 32), FleetRegistryToken: strings.Repeat("r", 32), KeyID: "fixture", SigningKey: signing, CA: ca, CAKey: signing})
	if e != nil {
		t.Fatal(e)
	}
	if f.api.Initialize(context.Background()) != nil {
		t.Fatal("API startup failed")
	}
	f.current.Store(f.api)
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.current.Load().Handler().ServeHTTP(w, r) }))
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafBytes}, PrivateKey: signing}}}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.http, e = controlclient.HTTPSClient(caFile)
	if e != nil {
		t.Fatal(e)
	}
	f.version = 1
	f.change(&FleetCohort{Devices: []string{"residual-synthetic-audience-a", "residual-synthetic-audience-b"}}, nil)
	udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := udp.LocalAddr().String()
	udp.Close()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	goexe := filepath.Join(runtime.GOROOT(), "bin", "go"+suffix)
	for _, which := range []string{"old", "new"} {
		path := filepath.Join(root, which+suffix)
		if vmPayload != "" {
			data, err := os.ReadFile(filepath.Join(vmPayload, "relay-"+which))
			if err != nil || os.WriteFile(path, data, 0700) != nil {
				t.Fatal("prebuilt VM relay fixture unavailable")
			}
		} else {
			cmd := exec.Command(goexe, "build", "-o", path, "-ldflags", "-X main.variant="+which, "../../internal/artifactfixture")
			if b, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("owned relay fixture build failed: %s", b)
			}
		}
		f.files[which] = path
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(b)
		identity := FleetArtifact{SourceCommit: strings.Repeat("a", 40), SHA256: hex.EncodeToString(h[:]), Bytes: uint64(len(b))}
		if which == "new" {
			identity.SourceCommit = strings.Repeat("b", 40)
		}
		manifest := relayartifact.Manifest{Schema: 1, Node: labNode, Platform: runtime.GOOS + "-amd64", Component: "relay", Identity: relayartifact.Identity(identity)}
		raw, e := security.Sign(relayartifact.ManifestDomain, "release", rk, manifest)
		if e != nil {
			t.Fatal(e)
		}
		if which == "old" {
			f.old = identity
			f.oldManifest = raw
		} else {
			f.new = identity
			f.newManifest = raw
		}
	}
	if runtime.GOOS == "linux" {
		f.proofTool = filepath.Join(root, "witness-tool")
		if vmPayload != "" {
			f.proofTool = filepath.Join(vmPayload, "witness-tool")
		} else if out, e := exec.Command(goexe, "build", "-o", f.proofTool, "../../tools/relay-artifact-proof").CombinedOutput(); e != nil {
			t.Fatalf("witness CLI build failed: %s", out)
		}
		public, _ := json.Marshal(map[string]string{"release": base64.RawURLEncoding.EncodeToString(rp)})
		f.proofTrust = put("release-trust.json", public)
		witnessBytes, _ := x509.MarshalPKCS8PrivateKey(wk)
		f.proofKey = put("witness-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: witnessBytes}))
	}
	token := strings.Repeat("h", 32)
	sum := sha256.Sum256([]byte(token))
	limits := security.FleetResources{Sessions: 8, Flows: 128, Packets: 1000, Bits: 8000000, Opens: 128}
	for _, id := range []string{labNode, "fixture-de", "fixture-nl"} {
		n := FleetRegistryNode{ID: id, Address: address, Phase: security.FleetStaged, Limits: limits, ProbeDevice: "synthetic-probe", ProbeTarget: "127.0.0.1:443", HeartbeatSHA256: hex.EncodeToString(sum[:]), FleetArtifact: f.old}
		f.change(nil, &n)
		n.Phase = security.FleetDrain
		n.ProbeDevice = ""
		n.ProbeTarget = ""
		n.HeartbeatSHA256 = ""
		f.change(nil, &n)
		if id == labNode {
			f.node = n
		}
	}
	cfg := map[string]any{"Address": address, "Node": f.node.ID, "CP": f.server.URL, "CA": caFile, "Cert": serverFile, "Key": keyFile, "Heartbeat": token, "Trust": map[string]string{"fixture": base64.RawURLEncoding.EncodeToString(signing.Public().(ed25519.PublicKey))}}
	b, _ := json.Marshal(cfg)
	f.config = put("relay.json", b)
	t.Cleanup(f.stop)
	f.start("old")
	return f
}

func TestFleetArtifactAPIRealRelayUpdateAndRestore(t *testing.T) {
	f := newArtifactLab(t)
	before := f.snapshotOthers()
	originalNode, err := readFleetRow(context.Background(), f.s.DB, f.node.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	originalLimits := originalNode.Fleet.Limits
	// An independent ordinary socket remains the same connection through every
	// control-plane step; the operation has no routing or socket control path.
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	a, e := net.Dial("tcp", listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := listener.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	go io.Copy(b, b)
	checkSocket := func() {
		t.Helper()
		_ = a.SetDeadline(time.Now().Add(time.Second))
		if _, e := a.Write([]byte("alive")); e != nil {
			t.Fatal("ordinary connection changed")
		}
		p := make([]byte, 5)
		if _, e := io.ReadFull(a, p); e != nil || string(p) != "alive" {
			t.Fatal("ordinary connection lost")
		}
	}
	// A correct binary at another PID/port, or retained new bytes while the old
	// process runs, cannot produce an independent executable witness.
	witnessScope := relayartifact.Witness{Node: f.node.ID, Address: f.node.Address, Step: "prepare", Challenge: strings.Repeat("e", 32), RegistryVersion: f.version}
	if _, err := relayartifact.Observe(uint32(f.command.Process.Pid), f.files["new"], f.newManifest, f.releaseKeys, witnessScope, runtime.GOOS+"-amd64"); err == nil {
		t.Fatal("claimed new file accepted while old binary runs")
	}
	witnessScope.Address = "127.0.0.1:1"
	if _, err := relayartifact.Observe(uint32(f.command.Process.Pid), f.files["old"], f.oldManifest, f.releaseKeys, witnessScope, runtime.GOOS+"-amd64"); err == nil {
		t.Fatal("unowned endpoint accepted")
	}
	devicePub, _, _ := ed25519.GenerateKey(rand.Reader)
	cp := &controlclient.Client{BaseURL: f.server.URL, HTTP: f.http, DeviceID: "synthetic-probe"}
	if _, err := cp.Register(context.Background(), "synthetic", base64.RawURLEncoding.EncodeToString(devicePub), strings.Repeat("a", 32)); err != nil {
		t.Fatal("fixture device registration failed")
	}
	authorize := func(ttl time.Duration) int {
		operation, _ := security.NewID()
		q := PilotAuthorization{Operation: operation, Scope: security.PilotScope{Device: "synthetic-probe", DeviceKey: security.Fingerprint(devicePub), Node: f.node.ID, Address: f.node.Address, RelayKey: security.Fingerprint(devicePub), ServerName: "fixture-fi.invalid", Target: netip.MustParseAddrPort("127.0.0.1:443"), Boot: strings.Repeat("c", 32), MaxBytes: 1024, BitsPerSecond: 8000, FlowMilliseconds: 1000}, ExpiresAt: time.Now().UTC().Add(ttl)}
		raw, _ := json.Marshal(q)
		req, _ := http.NewRequest("POST", f.server.URL+"/api/v1/fleet/pilot/authorize", bytes.NewReader(raw))
		keyByte := "r"
		if f.returnOnly {
			keyByte = "t"
		}
		req.Header.Set("Authorization", "Bearer "+strings.Repeat(keyByte, 32))
		res, err := f.http.Do(req)
		if err != nil {
			t.Fatal("pilot authorization request failed")
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	prep := f.operation("prepare", "old")
	if authorize(3*time.Second) != 200 {
		t.Fatal("synthetic pending grant not created")
	}
	if st, _ := f.request(prep, true); st != 409 {
		t.Fatal("unexpired pilot grant raced artifact prepare")
	}
	<-time.NewTimer(3100 * time.Millisecond).C

	clone := func(q FleetRegistryChange) FleetRegistryChange {
		raw, _ := json.Marshal(q)
		var out FleetRegistryChange
		_ = json.Unmarshal(raw, &out)
		return out
	}
	for _, name := range []string{"wrong-old-hash", "DE", "NL", "release-signature", "witness-signature", "wrong-version", "implicit-node", "unsigned-manifest"} {
		t.Run(name, func(t *testing.T) {
			q := clone(prep)
			switch name {
			case "wrong-old-hash":
				q.Artifact.Expected.SHA256 = strings.Repeat("d", 64)
			case "DE":
				q.Artifact.Node = "fixture-de"
			case "NL":
				q.Artifact.Node = "fixture-nl"
			case "release-signature":
				q.Artifact.NewManifest = append([]byte(nil), q.Artifact.OldManifest...)
			case "witness-signature":
				var w relayartifact.Witness
				_ = security.Verify(relayartifact.WitnessDomain, map[string]ed25519.PublicKey{"witness": f.witness.Public().(ed25519.PublicKey)}, q.Artifact.Evidence, &w)
				q.Artifact.Evidence, _ = security.Sign(relayartifact.WitnessDomain, "witness", f.release, w)
			case "wrong-version":
				q.ExpectedVersion--
			case "implicit-node":
				n := f.node
				q.Node = &n
			case "unsigned-manifest":
				q.Artifact.NewManifest = json.RawMessage(`{}`)
			}
			if st, _ := f.request(q, true); st != 409 {
				t.Fatalf("unsafe artifact change status=%d", st)
			}
			if f.transition() != nil {
				t.Fatal("rejected prepare left state")
			}
		})
	}
	if st, _ := f.request(prep, false); st != 401 {
		t.Fatal("operator authentication bypass")
	}
	implicit := f.node
	implicit.FleetArtifact = f.new
	id, _ := security.NewID()
	if st, _ := f.request(FleetRegistryChange{Operation: id, ExpectedVersion: f.version, Node: &implicit}, true); st != 409 {
		t.Fatal("ordinary API silently replaced artifact")
	}
	// Default-disabled authority does not gain access merely from a valid token.
	disabledSettings := f.api.Settings
	disabledSettings.ArtifactTransitions = false
	disabledSettings.ArtifactReturnToken = ""
	disabled, e := New(f.s, disabledSettings)
	if e != nil {
		t.Fatal(e)
	}
	f.current.Store(disabled)
	if st, _ := f.request(prep, true); st != 409 {
		t.Fatal("default-off artifact authority bypass")
	}
	f.current.Store(f.api)
	// Faults both before and after commit retain the hold across API recreation;
	// recovery observes the original retained signed executable, never DB edits.
	for _, phase := range []string{"prepared", "committed"} {
		f.apply(f.operation("prepare", "old"))
		checkSocket()
		f.ack()
		f.start("new")
		if phase == "committed" {
			f.apply(f.operation("commit", "new"))
			f.ack()
		}
		restarted, e := New(f.s, f.api.Settings)
		if e != nil {
			t.Fatal(e)
		}
		f.current.Store(restarted)
		if f.transition() == nil {
			t.Fatal("restart discarded hold")
		}
		if authorize(time.Minute) != 409 {
			t.Fatal("artifact hold allowed new pilot authorization")
		}
		// Normal maintenance cannot remove or activate a held node.
		n := f.node
		n.Maintenance = true
		op, _ := security.NewID()
		if st, _ := f.request(FleetRegistryChange{Operation: op, ExpectedVersion: f.version, Node: &n}, true); st != 409 {
			t.Fatal("ordinary maintenance removed artifact hold")
		}
		f.start("old")
		f.apply(f.operation("restore", "old"))
		f.ack()
		f.apply(f.operation("finish", "old"))
		f.ack()
		if f.transition() != nil || f.snapshotOthers() != before {
			t.Fatal("fault recovery altered unrelated state")
		}
		checkSocket()
	}
	prep = f.operation("prepare", "old")
	f.apply(prep)
	checkSocket()
	if f.transition() == nil {
		t.Fatal("prepare did not persist hold")
	}
	if st, v := f.request(prep, true); st != 200 || v != f.version {
		t.Fatal("current idempotent retry failed")
	}
	f.ack()
	f.start("new")
	commit := f.operation("commit", "new")
	var oldAudit int
	_ = f.s.DB.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE action='fleet.change'").Scan(&oldAudit)
	type reply struct {
		st int
		v  uint64
	}
	responses := make(chan reply, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		q := clone(commit)
		q.Operation, _ = security.NewID()
		wg.Add(1)
		go func() { defer wg.Done(); st, v := f.request(q, true); responses <- reply{st, v} }()
	}
	wg.Wait()
	close(responses)
	winners := 0
	for r := range responses {
		if r.st == 200 {
			winners++
			f.version = r.v
		} else if r.st != 409 {
			t.Fatalf("unexpected race status=%d", r.st)
		}
	}
	var newAudit int
	_ = f.s.DB.QueryRow(context.Background(), "SELECT count(*) FROM audit_log WHERE action='fleet.change'").Scan(&newAudit)
	if winners != 1 || newAudit != oldAudit+1 {
		t.Fatal("concurrent CAS/audit not exactly once")
	}
	checkSocket()
	f.ack()
	if st, _ := f.request(prep, true); st != 409 {
		t.Fatal("historical receipt treated as current state")
	}
	finish := f.operation("finish", "new")
	f.apply(finish)
	f.ack()
	if f.transition() != nil {
		t.Fatal("finished hold left behind")
	}
	// Start a second signed transition, then simulate an interrupted installer:
	// new binary running, old target requested. A new API instance uses durable
	// metadata; no direct SQL correction is used for recovery.
	f.old, f.new = f.new, f.old
	f.oldManifest, f.newManifest = f.newManifest, f.oldManifest
	f.files["old"], f.files["new"] = f.files["new"], f.files["old"]
	f.apply(f.operation("prepare", "old"))
	f.ack()
	f.start("new")
	restarted, e := New(f.s, f.api.Settings)
	if e != nil {
		t.Fatal(e)
	}
	f.current.Store(restarted)
	f.apply(f.operation("commit", "new"))
	f.ack()
	f.apply(f.operation("finish", "new"))
	f.ack()
	if f.transition() != nil || f.snapshotOthers() != before {
		t.Fatal("rollback altered DE/NL/audience/limits")
	}
	checkSocket()
	finalNode, err := readFleetRow(context.Background(), f.s.DB, f.node.ID, false)
	if err != nil || finalNode.Fleet.Limits != originalLimits {
		t.Fatal("FI limits changed during artifact transition")
	}
	rows, e := f.s.DB.Query(context.Background(), "SELECT entity_id FROM audit_log WHERE action='fleet.artifact.evidence' ORDER BY id")
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	audited := 0
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			t.Fatal("audit read failed")
		}
		var proof struct{ Witness []byte }
		if json.Unmarshal([]byte(raw), &proof) != nil {
			t.Fatal("audit decode failed")
		}
		var historical relayartifact.Witness
		if security.Verify(relayartifact.WitnessDomain, map[string]ed25519.PublicKey{"witness": f.witness.Public().(ed25519.PublicKey)}, proof.Witness, &historical) != nil {
			t.Fatal("durable audit signature not preserved")
		}
		audited++
	}
	if rows.Err() != nil || audited != 13 {
		t.Fatalf("artifact evidence audit count=%d", audited)
	}
	t.Log("real signed artifacts + independent running-process witness; HTTPS registry prepare/commit/finish and inverse update PASS; ordinary socket unchanged; no SQL correction")
}

func TestFleetArtifactIdleGuards(t *testing.T) {
	now := time.Now()
	base := fleetRegistryMeta{Managed: true, Phase: security.FleetDrain, Sampled: true, Observed: now, AppliedVersion: 42}
	if !artifactNodeIdle(&base, FleetCohort{}, 42, now) {
		t.Fatal("idle baseline rejected")
	}
	for _, name := range []string{"unmanaged", "active", "unsampled", "stale", "future", "unacked", "sessions", "flows", "packets", "bits", "opens", "probe", "target", "canary", "cohort"} {
		t.Run(name, func(t *testing.T) {
			m := base
			switch name {
			case "unmanaged":
				m.Managed = false
			case "active":
				m.Phase = security.FleetActive
			case "unsampled":
				m.Sampled = false
			case "stale":
				m.Observed = now.Add(-security.FleetFreshness)
			case "future":
				m.Observed = now.Add(2 * time.Second)
			case "unacked":
				m.AppliedVersion--
			case "sessions":
				m.Load.Sessions = 1
			case "flows":
				m.Load.Flows = 1
			case "packets":
				m.Load.Packets = 1
			case "bits":
				m.Load.Bits = 1
			case "opens":
				m.Load.Opens = 1
			case "probe":
				m.ProbeDevice = "other"
			case "target":
				m.ProbeTarget = "other"
			case "canary":
				m.CanaryDevice = "other"
			}
			cohort := FleetCohort{}
			if name == "cohort" {
				cohort.Enabled = true
			}
			if artifactNodeIdle(&m, cohort, 42, now) {
				t.Fatal("unsafe snapshot admitted")
			}
		})
	}
}

func TestFleetArtifactAuthorityDefaultOffAndIndependentKeys(t *testing.T) {
	if validateArtifactAuthority(Settings{}) != nil {
		t.Fatal("default off broken")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	r, _, _ := ed25519.GenerateKey(rand.Reader)
	w, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg := Settings{ArtifactTransitions: true, ArtifactNode: "fixture-fi", ArtifactPlatform: "linux-amd64", FleetRegistryToken: strings.Repeat("r", 32), SigningKey: key, ArtifactReleaseKeys: map[string]ed25519.PublicKey{"r": r}, ArtifactWitnessKeys: map[string]ed25519.PublicKey{"w": w}}
	if validateArtifactAuthority(cfg) != nil {
		t.Fatal("separate keys rejected")
	}
	for _, name := range []string{"no-node", "no-platform", "no-operator", "shared-key", "CP-key", "missing-key"} {
		t.Run(name, func(t *testing.T) {
			c := cfg
			switch name {
			case "no-node":
				c.ArtifactNode = ""
			case "no-platform":
				c.ArtifactPlatform = ""
			case "no-operator":
				c.FleetRegistryToken = ""
			case "shared-key":
				c.ArtifactWitnessKeys = c.ArtifactReleaseKeys
			case "CP-key":
				c.ArtifactReleaseKeys = map[string]ed25519.PublicKey{"r": pub}
			case "missing-key":
				c.ArtifactWitnessKeys = nil
			}
			if validateArtifactAuthority(c) == nil {
				t.Fatal("unsafe authority enabled")
			}
		})
	}
}

func isFIReturnGuest() bool {
	model, err := os.ReadFile("/sys/class/dmi/id/product_name")
	init, initErr := os.ReadFile("/proc/1/comm")
	interfaces, iErr := net.Interfaces()
	return runtime.GOOS == "linux" && err == nil && strings.TrimSpace(string(model)) == "VELIQ-FI-ISOLATED-VM" &&
		initErr == nil && strings.TrimSpace(string(init)) == "systemd" && iErr == nil &&
		len(interfaces) == 1 && interfaces[0].Flags&net.FlagLoopback != 0
}
