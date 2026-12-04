package controlplane

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"github.com/buzzmean/veliq/tools/echo"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/quic-go/quic-go"
)

type pilotFixture struct {
	relayConfig relay.Config

	t          *testing.T
	s          *Store
	api        *API
	http       *httptest.Server
	origin     *httptest.Server
	r          *relay.Server
	gate       *relay.FleetAdmission
	keys       map[string]ed25519.PublicKey
	issuer     ed25519.PrivateKey
	clients    map[string]*controlclient.Client
	tls        map[string]*tls.Config
	roots      *x509.CertPool
	scope      security.PilotScope
	originHits atomic.Int64
	before     string
}

func newPilotFixture(t *testing.T) *pilotFixture {
	t.Helper()
	return newPilotFixtureWithOrigin(t, "fixture-origin.invalid", "")
}

func newPilotFixtureWithOrigin(t *testing.T, originName, syntheticTarget string) *pilotFixture {
	t.Helper()
	f := &pilotFixture{t: t, s: codeStore(t), clients: map[string]*controlclient.Client{}, tls: map[string]*tls.Config{}}
	ctx := context.Background()
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	f.issuer = key
	f.keys = map[string]ed25519.PublicKey{"fixture": pub}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ephemeral pilot fixture CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caRaw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	root, e := x509.ParseCertificate(caRaw)
	if e != nil {
		t.Fatal(e)
	}
	f.roots = x509.NewCertPool()
	f.roots.AddCert(root)
	serial := int64(1)
	issue := func(name string, usage x509.ExtKeyUsage) tls.Certificate {
		serial++
		p, k, _ := ed25519.GenerateKey(rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		b, e := x509.CreateCertificate(rand.Reader, leaf, root, p, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: k}
	}
	relayCert := issue("fixture-fi.invalid", x509.ExtKeyUsageServerAuth)
	originCert := issue(originName, x509.ExtKeyUsageServerAuth)
	cpCert := issue("fixture-cp.invalid", x509.ExtKeyUsageServerAuth)
	f.origin = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.originHits.Add(1)
		w.Write([]byte("fixture-origin-https"))
	}))
	f.origin.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{originCert}}
	f.origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.origin.StartTLS()
	target := netip.MustParseAddrPort(f.origin.Listener.Addr().String())
	if syntheticTarget != "" {
		// The separate test overlay maps this exact destination to the TLS fixture.
		target = netip.MustParseAddrPort(syntheticTarget)
		t.Setenv("VELIQ_LAB_ORIGIN", f.origin.Listener.Addr().String())
	}
	t.Cleanup(f.origin.Close)
	f.api, e = New(f.s, Settings{IsolatedPilot: true, PilotNode: "fixture-fi", PilotDevice: "synthetic-pc7", PilotTarget: target, AdminToken: strings.Repeat("a", 32), FleetRegistryToken: strings.Repeat("r", 32), KeyID: "fixture", SigningKey: key, CA: root, CAKey: key})
	if e != nil {
		t.Fatal(e)
	}
	f.http = httptest.NewUnstartedServer(f.api.Handler())
	f.http.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cpCert}}
	f.http.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.http.StartTLS()
	t.Cleanup(f.http.Close)
	httpClient := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots}}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("fixture no redirects") }}
	}
	for _, id := range []string{"synthetic-pc7", "synthetic-pc14", "synthetic-pc13"} {
		cert := issue(id, x509.ExtKeyUsageClientAuth)
		k := cert.PrivateKey.(ed25519.PrivateKey)
		pub := k.Public().(ed25519.PublicKey)
		if e = f.s.Register(ctx, Device{ID: id, Name: "synthetic", PublicKey: base64.RawURLEncoding.EncodeToString(pub)}); e != nil {
			t.Fatal(e)
		}
		f.clients[id] = &controlclient.Client{BaseURL: f.http.URL, HTTP: httpClient(), DeviceID: id, DeviceKey: k}
		f.tls[id] = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, ServerName: "fixture-fi.invalid", Certificates: []tls.Certificate{cert}}
	}
	cp := &controlclient.Client{BaseURL: f.http.URL, HTTP: httpClient()}
	f.gate, e = relay.NewFleetAdmission("fixture-fi", f.keys)
	if e != nil {
		t.Fatal(e)
	}
	f.relayConfig = relay.Config{TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{relayCert}, ClientCAs: f.roots, ClientAuth: tls.RequireAndVerifyClientCert}, TicketVerifier: security.NewTicketVerifier(f.keys, "fixture-fi"), Fleet: f.gate, Pilot: &relay.PilotConfig{Enabled: true, Keys: f.keys, CurrentCheck: cp.CheckPilot}, MaxSessions: 4, MaxFlows: 8, Allow: []netip.Prefix{netip.PrefixFrom(target.Addr(), 32)}}
	f.r, e = relay.Listen("127.0.0.1:0", f.relayConfig)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		f.r.Close()
		if f.r.Metrics.Sessions.Load() != 0 || f.r.Metrics.Flows.Load() != 0 {
			t.Error("relay cleanup leak")
		}
	})

	node, boot, relayKey, enabled := f.r.PilotDescriptor()
	if !enabled {
		t.Fatal("pilot disabled")
	}
	f.scope = security.PilotScope{Device: "synthetic-pc7", DeviceKey: security.Fingerprint(f.clients["synthetic-pc7"].DeviceKey.Public().(ed25519.PublicKey)), Node: node, Address: f.r.Addr().String(), RelayKey: relayKey, ServerName: "fixture-fi.invalid", Target: target, Boot: boot, MaxBytes: 64 * 1024, BitsPerSecond: 1000000, FlowMilliseconds: 3000}
	limits := security.FleetResources{Sessions: 4, Flows: 8, Packets: 1024, Bits: 8000000, Opens: 128}
	cohort := FleetCohort{Enabled: false, Devices: []string{"synthetic-pc7", "synthetic-pc14", "synthetic-pc13"}}
	row := fleetRegistryRow{ID: security.FleetProofAudience, Fleet: &fleetRegistryMeta{Managed: true, RegistryVersion: 2, Cohort: &cohort}}
	raw, _ := json.Marshal(row)
	if _, e = f.s.DB.Exec(ctx, "INSERT INTO relay_nodes(id,metadata) VALUES($1,$2)", row.ID, raw); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"fixture-fi", "fixture-de", "fixture-nl"} {
		row = fleetRegistryRow{ID: id, Address: f.r.Addr().String(), Fleet: &fleetRegistryMeta{Managed: true, Phase: security.FleetDrain, Limits: limits, Sampled: true, Observed: now, AppliedVersion: 2}}
		raw, _ = json.Marshal(row)
		if _, e = f.s.DB.Exec(ctx, "INSERT INTO relay_nodes(id,metadata) VALUES($1,$2)", id, raw); e != nil {
			t.Fatal(e)
		}
	}
	signed, e := security.Sign(security.FleetNodeDomain, "fixture", key, security.FleetNodePolicy{Schema: 1, Version: 2, NodeID: node, Phase: security.FleetDrain, IssuedAt: now, AdmitUntil: now.Add(security.FleetFreshness), Limits: limits})
	if e != nil {
		t.Fatal(e)
	}
	if e = f.gate.Apply(signed, now); e != nil {
		t.Fatal(e)
	}
	f.before = f.unchanged()
	t.Cleanup(func() {
		if got := f.unchanged(); got != f.before {
			t.Error("ordinary registry/group/device/financial state changed")
		}
	})
	return f
}
func (f *pilotFixture) unchanged() string {
	f.t.Helper()
	var out string
	e := f.s.DB.QueryRow(context.Background(), `SELECT jsonb_build_object('registry',(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM relay_nodes r),'devices',(SELECT jsonb_agg(to_jsonb(d) ORDER BY id) FROM devices d),'subscriptions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM subscriptions s),'payments',(SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM payments p))::text`).Scan(&out)
	if e != nil {
		f.t.Fatal(e)
	}
	return out
}
func (f *pilotFixture) operator(path string, q any) (int, []byte) {
	f.t.Helper()
	raw, _ := json.Marshal(q)
	req, e := http.NewRequest("POST", f.http.URL+path, bytes.NewReader(raw))
	if e != nil {
		f.t.Fatal(e)
	}
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("r", 32))
	res, e := f.clients["synthetic-pc7"].HTTP.Do(req)
	if e != nil {
		f.t.Fatal(e)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}
func (f *pilotFixture) authorize(ttl time.Duration) string {
	f.t.Helper()
	op, _ := security.NewID()
	q := PilotAuthorization{Operation: op, Scope: f.scope, ExpiresAt: time.Now().UTC().Add(ttl)}
	st, raw := f.operator("/api/v1/fleet/pilot/authorize", q)
	if st != 200 {
		f.t.Fatalf("authorization status=%d", st)
	}
	var out struct {
		ID string `json:"grant_id"`
	}
	if json.Unmarshal(raw, &out) != nil || len(out.ID) != 32 {
		f.t.Fatal("grant ID unavailable")
	}
	return out.ID
}
func (f *pilotFixture) ticket(id string) []byte {
	f.t.Helper()
	raw, e := f.clients["synthetic-pc7"].PilotTicket(context.Background(), true, id)
	if e != nil {
		f.t.Fatal(e)
	}
	return raw
}
func (f *pilotFixture) rawDial(id string, raw []byte) (*quic.Conn, error) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	cfg := f.tls[id].Clone()
	cfg.NextProtos = []string{protocol.PilotALPN}
	c, e := quic.DialAddr(ctx, f.r.Addr().String(), cfg, transport.ClientQUICConfig())
	if e != nil {
		return nil, e
	}
	stream, e := c.OpenStreamSync(ctx)
	if e != nil {
		c.CloseWithError(0, "fixture failure")
		return nil, e
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	if e = protocol.WriteTicket(stream, raw); e != nil {
		c.CloseWithError(0, "fixture failure")
		return nil, e
	}
	ack, e := protocol.ReadLeaseAck(stream)
	if e != nil || ack.Status != 0 {
		c.CloseWithError(0, "fixture rejected")
		return nil, security.ErrPilot
	}
	return c, nil
}
func rawPilotOpen(c *quic.Conn, target netip.AddrPort, kind byte) (*quic.Stream, byte, error) {
	return rawPilotOpenID(c, target, kind, 1)
}
func rawPilotOpenID(c *quic.Conn, target netip.AddrPort, kind byte, id uint32) (*quic.Stream, byte, error) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	st, e := c.OpenStreamSync(ctx)
	if e != nil {
		return nil, 255, e
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	if e = (protocol.Open{ID: id, Kind: kind, Destination: target}).Write(st); e != nil {
		st.Close()
		return nil, 255, e
	}
	var ack [1]byte
	_, e = io.ReadFull(st, ack[:])
	if e != nil || ack[0] != 0 {
		st.CancelRead(0)
		st.Close()
		return nil, ack[0], security.ErrPilot
	}
	return st, 0, nil
}
func TestPilotPostgresCPClientRelayHTTPS(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(time.Minute)
	budget := &transport.FleetBudget{}
	before := budget.Snapshot()
	var stages []string
	out := f.clients["synthetic-pc7"].ProbePilot(context.Background(), true, id, f.scope, f.keys, f.tls["synthetic-pc7"], &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, ServerName: "fixture-origin.invalid"}, budget, func(v controlclient.PilotReport) { stages = append(stages, v.Stage) })
	if out.Stage != "complete" || out.Code != "http_200" || out.HTTPStatus != 200 || out.Bytes != int64(len("fixture-origin-https")) || f.originHits.Load() != 1 {
		t.Fatalf("probe stage=%s code=%s status=%d hits=%d", out.Stage, out.Code, out.HTTPStatus, f.originHits.Load())
	}
	if !reflect.DeepEqual(before, budget.Snapshot()) {
		t.Fatal("client OFF/budget not preserved")
	}
	for _, id := range []string{"synthetic-pc7", "synthetic-pc14", "synthetic-pc13"} {
		p, e := f.s.fleetPolicy(context.Background(), id, time.Now())
		if e != nil || p.Enabled || len(p.Candidates) != 0 {
			t.Fatal("normal OFF policy changed")
		}
	}
	t.Logf("real CP HTTPS+Postgres+one-shot issuance+QUIC/mTLS+stock TCP OPEN+origin TLS+HTTP200; stages=%v", stages)
}
func TestPilotIssuerRejectsOtherDevicesAndRepeat(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(time.Minute)
	for _, device := range []string{"synthetic-pc14", "synthetic-pc13"} {
		if _, e := f.clients[device].PilotTicket(context.Background(), true, id); e == nil {
			t.Fatal("wrong device issued")
		}
	}
	forged := *f.clients["synthetic-pc7"]
	forged.DeviceKey = f.clients["synthetic-pc14"].DeviceKey
	if _, e := forged.PilotTicket(context.Background(), true, id); e == nil {
		t.Fatal("claimed device ID bypassed proof key binding")
	}
	f.ticket(id)
	if _, e := f.clients["synthetic-pc7"].PilotTicket(context.Background(), true, id); e == nil {
		t.Fatal("ticket issued twice")
	}
}
func TestPilotRelayRejectsForwardedCredential(t *testing.T) {
	for _, id := range []string{"synthetic-pc14", "synthetic-pc13"} {
		t.Run(id, func(t *testing.T) {
			f := newPilotFixture(t)
			raw := f.ticket(f.authorize(time.Minute))
			if c, e := f.rawDial(id, raw); e == nil {
				c.CloseWithError(0, "unexpected")
				t.Fatal("forwarded grant accepted")
			}
			if f.originHits.Load() != 0 || f.r.Metrics.TCPConnections.Load() != 0 {
				t.Fatal("denied auth dialled")
			}
		})
	}
}
func TestPilotServerChecksEveryOpen(t *testing.T) {
	for _, scenario := range []string{"other-target", "other-port", "UDP", "revoked", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			f := newPilotFixture(t)
			ttl := time.Minute
			if scenario == "expired" {
				ttl = 2 * time.Second
			}
			id := f.authorize(ttl)
			raw := f.ticket(id)
			g, e := security.VerifyPilot(f.keys, raw, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			c, e := f.rawDial("synthetic-pc7", raw)
			if e != nil {
				t.Fatal(e)
			}
			defer c.CloseWithError(0, "fixture done")
			target, kind := f.scope.Target, byte(protocol.TCP)
			switch scenario {
			case "other-target":
				target = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), target.Port())
			case "other-port":
				target = netip.AddrPortFrom(target.Addr(), 1)
			case "UDP":
				kind = protocol.UDP
			case "revoked":
				if st, _ := f.operator("/api/v1/fleet/pilot/revoke", map[string]string{"grant_id": id}); st != 204 {
					t.Fatal("revoke failed")
				}
			case "expired":
				timer := time.NewTimer(time.Until(g.ExpiresAt) + 10*time.Millisecond)
				<-timer.C
			}
			if stream, _, e := rawPilotOpen(c, target, kind); e == nil {
				stream.Close()
				t.Fatal("out-of-scope OPEN accepted")
			}
			if f.originHits.Load() != 0 || f.r.Metrics.TCPConnections.Load() != 0 {
				t.Fatal("denied OPEN reached target")
			}
		})
	}
}

func TestPilotConcurrentOneShotIssuanceAndRestart(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(time.Minute)
	results := make(chan []byte, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, e := f.clients["synthetic-pc7"].PilotTicket(context.Background(), true, id)
			if e != nil {
				results <- nil
			} else {
				results <- raw
			}
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	var raw []byte
	for v := range results {
		if v != nil {
			count++
			raw = v
		}
	}
	if count != 1 {
		t.Fatalf("concurrent issuance count=%d", count)
	}
	// A new API process uses the same durable DB. Issuance must not reset.
	restarted, e := New(f.s, f.api.Settings)
	if e != nil {
		t.Fatal(e)
	}
	old := httptest.NewUnstartedServer(restarted.Handler())
	old.TLS = f.http.TLS.Clone()
	old.StartTLS()
	defer old.Close()
	cp := *f.clients["synthetic-pc7"]
	cp.BaseURL = old.URL
	if _, e = cp.PilotTicket(context.Background(), true, id); e == nil {
		t.Fatal("CP restart reissued spent grant")
	}
	c, e := f.rawDial("synthetic-pc7", raw)
	if e != nil {
		t.Fatal(e)
	}
	c.CloseWithError(0, "first use finished")
	until := time.Now().Add(time.Second)
	for f.r.Metrics.Sessions.Load() != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if again, e := f.rawDial("synthetic-pc7", raw); e == nil {
		again.CloseWithError(0, "unexpected")
		t.Fatal("relay accepted sequential grant replay")
	}
}
func TestPilotOldGrantRejectedByNewRelayBoot(t *testing.T) {
	f := newPilotFixture(t)
	raw := f.ticket(f.authorize(time.Minute))
	g, e := security.VerifyPilot(f.keys, raw, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	f.r.Close()
	var checks atomic.Int64
	cfg := f.relayConfig
	pilot := *cfg.Pilot
	original := pilot.CurrentCheck
	pilot.CurrentCheck = func(ctx context.Context, raw []byte, nonce string) ([]byte, error) {
		checks.Add(1)
		return original(ctx, raw, nonce)
	}
	cfg.Pilot = &pilot
	f.r, e = relay.Listen("127.0.0.1:0", cfg)
	if e != nil {
		t.Fatal(e)
	}
	_, boot, _, _ := f.r.PilotDescriptor()
	if boot == g.Scope.Boot {
		t.Fatal("relay boot reused")
	}
	if c, e := f.rawDial("synthetic-pc7", raw); e == nil {
		c.CloseWithError(0, "unexpected")
		t.Fatal("old boot grant authenticated after relay restart")
	}
	if checks.Load() != 0 || f.r.Metrics.AuthFailures.Load() != 1 {
		t.Fatal("restart negative did not reject by boot before current-state RPC")
	}
}

func TestPilotAuthorizationIdempotencyDoesNotExtendTTL(t *testing.T) {
	f := newPilotFixture(t)
	op, _ := security.NewID()
	q := PilotAuthorization{Operation: op, Scope: f.scope, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	st, a := f.operator("/api/v1/fleet/pilot/authorize", q)
	if st != 200 {
		t.Fatal(st)
	}
	st, b := f.operator("/api/v1/fleet/pilot/authorize", q)
	if st != 200 || !bytes.Equal(a, b) {
		t.Fatal("idempotent authorize changed grant")
	}
	q.ExpiresAt = q.ExpiresAt.Add(time.Second)
	if st, _ = f.operator("/api/v1/fleet/pilot/authorize", q); st != 409 {
		t.Fatal("operation replay extended grant")
	}
}
func TestPilotDefaultOffAndNormalDrain(t *testing.T) {
	f := newPilotFixture(t)
	settings := f.api.Settings
	settings.IsolatedPilot = false
	disabled, e := New(f.s, settings)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"authorize", "ticket", "check", "revoke"} {
		w := httptest.NewRecorder()
		disabled.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/fleet/pilot/"+path, strings.NewReader(`{}`)))
		if w.Code != 404 {
			t.Fatalf("disabled pilot endpoint %s=%d", path, w.Code)
		}
	}
	id, _ := security.NewID()
	now := time.Now().UTC()
	raw, e := security.Sign("ticket", "fixture", f.issuer, security.Ticket{ID: id, DeviceID: "synthetic-pc14", DeviceKey: security.Fingerprint(f.clients["synthetic-pc14"].DeviceKey.Public().(ed25519.PublicKey)), RelayID: f.scope.Node, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if c, e := transport.DialWithTicket(ctx, f.r.Addr().String(), f.tls["synthetic-pc14"], raw); e == nil {
		c.Close()
		t.Fatal("normal DRAIN opened by pilot flag")
	}
	if _, e = f.clients["synthetic-pc7"].PilotTicket(ctx, false, id); e == nil {
		t.Fatal("client default-off bypass")
	}
}

func TestPilotOperatorCannotBroadenPinnedNodeDeviceTarget(t *testing.T) {
	f := newPilotFixture(t)
	for _, scenario := range []string{"DE", "NL", "device", "target", "unauthorized"} {
		q := PilotAuthorization{Operation: strings.Repeat("a", 31) + scenario, Scope: f.scope, ExpiresAt: time.Now().UTC().Add(time.Minute)}
		switch scenario {
		case "DE":
			q.Scope.Node = "fixture-de"
		case "NL":
			q.Scope.Node = "fixture-nl"
		case "device":
			q.Scope.Device = "synthetic-pc14"
			q.Scope.DeviceKey = security.Fingerprint(f.clients["synthetic-pc14"].DeviceKey.Public().(ed25519.PublicKey))
		case "target":
			q.Scope.Target = netip.MustParseAddrPort("127.0.0.1:1")
		case "unauthorized":
			raw, _ := json.Marshal(q)
			w := httptest.NewRecorder()
			f.api.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/fleet/pilot/authorize", bytes.NewReader(raw)))
			if w.Code != 401 {
				t.Fatal("authorization without operator")
			}
			continue
		}
		if st, _ := f.operator("/api/v1/fleet/pilot/authorize", q); st != 403 {
			t.Fatalf("pinned scope %s status=%d", scenario, st)
		}
	}
}
func TestPilotGrantCannotOutliveIssuerExpiry(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(100 * time.Millisecond)
	time.Sleep(150 * time.Millisecond)
	if _, e := f.clients["synthetic-pc7"].PilotTicket(context.Background(), true, id); e == nil {
		t.Fatal("expired grant issued")
	}
}
func TestPilotConcurrentSessionsAndOpenBudget(t *testing.T) {
	f := newPilotFixture(t)
	raw := f.ticket(f.authorize(time.Minute))
	results := make(chan *quic.Conn, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := f.rawDial("synthetic-pc7", raw)
			if e != nil {
				results <- nil
			} else {
				results <- c
			}
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	var winner *quic.Conn
	for c := range results {
		if c != nil {
			count++
			winner = c
		}
	}
	if count != 1 {
		t.Fatalf("session count=%d", count)
	}
	defer winner.CloseWithError(0, "fixture done")
	opens := make(chan *quic.Stream, 8)
	for i := uint32(0); i < 8; i++ {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			st, _, e := rawPilotOpenID(winner, f.scope.Target, protocol.TCP, id+1)
			if e != nil {
				opens <- nil
			} else {
				opens <- st
			}
		}(i)
	}
	wg.Wait()
	close(opens)
	count = 0
	for st := range opens {
		if st != nil {
			count++
			st.CancelRead(0)
			st.Close()
		}
	}
	if count != 1 || f.r.Metrics.TCPConnections.Load() != 1 {
		t.Fatalf("concurrent flows=%d", count)
	}
}

func TestPilotPlainStartupDoesNotCreateOptionalStorage(t *testing.T) {
	s := codeStore(t)
	var exists bool
	if e := s.DB.QueryRow(context.Background(), "SELECT to_regclass('isolated_pilot_grants') IS NOT NULL").Scan(&exists); e != nil || exists {
		t.Fatal("default Migrate created optional pilot storage")
	}
	var version int
	if e := s.DB.QueryRow(context.Background(), "SELECT max(version) FROM schema_migrations").Scan(&version); e != nil || version != 15 {
		t.Fatal("ordinary schema changed")
	}
}

func TestPilotPreservesExistingOrdinaryTCPDuringDrain(t *testing.T) {
	f := newPilotFixture(t)
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	limits := security.FleetResources{Sessions: 4, Flows: 8, Packets: 1024, Bits: 8000000, Opens: 128}
	apply := func(version uint64, phase security.FleetPhase) {
		now := time.Now().UTC()
		raw, e := security.Sign(security.FleetNodeDomain, "fixture", f.issuer, security.FleetNodePolicy{Schema: 1, Version: version, NodeID: f.scope.Node, Phase: phase, IssuedAt: now, AdmitUntil: now.Add(security.FleetFreshness), Limits: limits})
		if e != nil {
			t.Fatal(e)
		}
		if e = f.gate.Apply(raw, now); e != nil {
			t.Fatal(e)
		}
	}
	apply(3, security.FleetActive)
	id, _ := security.NewID()
	now := time.Now().UTC()
	ticket, e := security.Sign("ticket", "fixture", f.issuer, security.Ticket{ID: id, DeviceID: "synthetic-pc14", DeviceKey: security.Fingerprint(f.clients["synthetic-pc14"].DeviceKey.Public().(ed25519.PublicKey)), RelayID: f.scope.Node, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if e != nil {
		t.Fatal(e)
	}
	old, e := transport.DialWithTicket(ctx, f.r.Addr().String(), f.tls["synthetic-pc14"], ticket)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	addr, closeEcho, e := echo.TCP()
	if e != nil {
		t.Fatal(e)
	}
	defer closeEcho()
	stream, e := old.OpenTCP(ctx, netip.MustParseAddrPort(addr.String()))
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	check := func() {
		if _, e := stream.Write([]byte("pinned")); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, 6)
		if _, e := io.ReadFull(stream, buf); e != nil || string(buf) != "pinned" {
			t.Fatal("existing flow changed")
		}
	}
	check()
	apply(4, security.FleetDrain)
	grant := f.authorize(time.Minute)
	budget := &transport.FleetBudget{}
	out := f.clients["synthetic-pc7"].ProbePilot(ctx, true, grant, f.scope, f.keys, f.tls["synthetic-pc7"], &tls.Config{RootCAs: f.roots, ServerName: "fixture-origin.invalid"}, budget, nil)
	if out.Code != "http_200" {
		t.Fatalf("pilot stage=%s/%s", out.Stage, out.Code)
	}
	check()
}

type pilotStreamConn struct {
	*quic.Stream
	local, remote net.Addr
}

func (c pilotStreamConn) LocalAddr() net.Addr  { return c.local }
func (c pilotStreamConn) RemoteAddr() net.Addr { return c.remote }
func TestPilotServerRejectsSequentialSecondFlow(t *testing.T) {
	f := newPilotFixture(t)
	raw := f.ticket(f.authorize(time.Minute))
	c, e := f.rawDial("synthetic-pc7", raw)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseWithError(0, "fixture done")
	st, _, e := rawPilotOpen(c, f.scope.Target, protocol.TCP)
	if e != nil {
		t.Fatal(e)
	}
	secure := tls.Client(pilotStreamConn{st, c.LocalAddr(), c.RemoteAddr()}, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, ServerName: "fixture-origin.invalid"})
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if e = secure.HandshakeContext(ctx); e != nil {
		t.Fatal(e)
	}
	secure.Close()
	until := time.Now().Add(time.Second)
	for f.r.Metrics.Flows.Load() != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if f.r.Metrics.Flows.Load() != 0 {
		t.Fatal("first flow not closed")
	}
	if st, _, e := rawPilotOpenID(c, f.scope.Target, protocol.TCP, 2); e == nil {
		st.Close()
		t.Fatal("one grant admitted a sequential second flow")
	}
	if f.r.Metrics.TCPConnections.Load() != 1 {
		t.Fatal("second upstream dial")
	}
}

func TestPilotCannotExceedNodeSpareRateBudget(t *testing.T) {
	f := newPilotFixture(t)
	ctx := context.Background()
	var original []byte
	if e := f.s.DB.QueryRow(ctx, "SELECT metadata FROM relay_nodes WHERE id=$1", f.scope.Node).Scan(&original); e != nil {
		t.Fatal(e)
	}
	var row fleetRegistryRow
	if json.Unmarshal(original, &row) != nil {
		t.Fatal("fixture row")
	}
	row.Fleet.Load.Bits = row.Fleet.Limits.Bits - f.scope.BitsPerSecond + 1
	changed, _ := json.Marshal(row)
	if _, e := f.s.DB.Exec(ctx, "UPDATE relay_nodes SET metadata=$2 WHERE id=$1", f.scope.Node, changed); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if _, e := f.s.DB.Exec(ctx, "UPDATE relay_nodes SET metadata=$2 WHERE id=$1", f.scope.Node, original); e != nil {
			t.Fatal(e)
		}
	}()
	op, _ := security.NewID()
	if st, _ := f.operator("/api/v1/fleet/pilot/authorize", PilotAuthorization{Operation: op, Scope: f.scope, ExpiresAt: time.Now().UTC().Add(time.Minute)}); st != 409 {
		t.Fatal("pilot rate exceeded shared node spare budget")
	}
}

// A current-state check must fit in one database connection. Otherwise concurrent
// handshakes can occupy the whole pool with read-only transactions and wait for
// a second connection until every authenticated client times out.
func TestPilotCurrentCheckSingleConnection(t *testing.T) {
	f := newPilotFixture(t)
	raw := f.ticket(f.authorize(time.Minute))
	grant, err := security.VerifyPilot(f.keys, raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.s.DB.Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err = (&Store{DB: pool}).checkPilot(ctx, grant, time.Now()); err != nil {
		t.Fatalf("current admission with one connection: %v", err)
	}
}

func TestOpenPilotTCPIndependentHTTPSCallerAndRelease(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(time.Minute)
	budget := &transport.FleetBudget{}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	openCtx, stopOpen := context.WithTimeout(ctx, 2*time.Second)
	defer stopOpen()
	before := budget.Snapshot()
	tcp, rx, tx := f.r.Metrics.TCPConnections.Load(), f.r.Metrics.RXBytes.Load(), f.r.Metrics.TXBytes.Load()
	raw, err := f.clients[f.scope.Device].OpenPilotTCPWithLifetime(openCtx, ctx, true, id, f.scope, f.keys, f.tls[f.scope.Device], budget)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	stopOpen()
	if err := raw.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if live := budget.Snapshot(); live.Enabled || live.Sessions != before.Sessions+1 || live.Probes != before.Probes+1 {
		t.Fatal("ordinary fleet changed or isolated permit missing", live)
	}
	sock := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.roots, ServerName: "fixture-origin.invalid"})
	if err := sock.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://fixture-origin.invalid/independent-path", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(sock); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(sock), req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || string(body) != "fixture-origin-https" || f.originHits.Load() != 1 {
		t.Fatalf("status=%d body=%q hits=%d err=%v", res.StatusCode, body, f.originHits.Load(), err)
	}
	if opened, fromClient, toClient := f.r.Metrics.TCPConnections.Load()-tcp, f.r.Metrics.RXBytes.Load()-rx, f.r.Metrics.TXBytes.Load()-tx; opened != 1 || fromClient == 0 || toClient == 0 {
		t.Fatalf("relay proof missing: opened=%d from_client=%d to_client=%d", opened, fromClient, toClient)
	} else {
		t.Logf("one relay flow, from_client=%d to_client=%d, HTTP 200 after cancellation of setup context", fromClient, toClient)
	}
	cancel()
	stopWaiting := time.Now().Add(time.Second)
	for budget.Snapshot() != before && time.Now().Before(stopWaiting) {
		time.Sleep(time.Millisecond)
	}
	if after := budget.Snapshot(); after != before {
		t.Fatal("connection close changed ordinary fleet or leaked permit", after)
	}
	if f.unchanged() != f.before {
		t.Fatal("ordinary registry changed")
	}
}

// This verifies actual CONNECT and HTTPS forwarding, not AUTO policy selection.
// The planner and owner are explicitly fixture-injected; no driver is installed.
func TestPilotHTTPSConnectTransportFixture(t *testing.T) {
	f := newPilotFixture(t)
	id := f.authorize(time.Minute)
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	budget := &transport.FleetBudget{}
	report := make(chan browserproxy.Record, 8)
	s, err := browserproxy.Listen(lifetime, browserproxy.Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return browserproxy.Owner{PID: 1, Profile: "fixture-connect"}, nil
		},
		Plan: func(_ context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
			if q.Ingress != "PAC_CONNECT" || !q.Secure || q.Host != "fixture-origin.invalid" || q.Port != 443 {
				return browserproxy.Plan{}, errors.New("outside fixture CONNECT scope")
			}
			return browserproxy.Plan{Enabled: true, Destination: f.scope.Target, Probe: "ISOLATED_TRANSPORT_FIXTURE",
				Policy: flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: f.scope.Node, Fallback: flowpolicy.Required}}, nil
		},
		OpenPlan: func(openCtx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
			open, stop := context.WithCancel(openCtx)
			defer stop()
			conn, err := f.clients[f.scope.Device].OpenPilotTCPWithLifetime(open, lifetime, true, id, f.scope, f.keys, f.tls[f.scope.Device], budget)
			return conn, plan, err
		},
		OnDiagnostic: func(r browserproxy.Record) {
			select {
			case report <- r:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	proxyURL, err := url.Parse("http://" + s.Address())
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: f.roots,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("fixture no redirects")
	}}
	res, err := client.Get("https://fixture-origin.invalid/standard-connect")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	transport.CloseIdleConnections()
	if err != nil || res.StatusCode != 200 || string(body) != "fixture-origin-https" || f.originHits.Load() != 1 {
		t.Fatalf("status=%d body=%q hits=%d err=%v", res.StatusCode, body, f.originHits.Load(), err)
	}
	select {
	case r := <-report:
		if r.Plan.Policy.RelayID != f.scope.Node || r.Sent == 0 || r.Received == 0 {
			t.Fatal("proxy receipt missing node or traffic", r.Result, r.Sent, r.Received)
		}
		t.Logf("CONNECT receipt: node=%s sent=%d received=%d", r.Plan.Policy.RelayID, r.Sent, r.Received)
	case <-time.After(4 * time.Second):
		t.Fatal("missing proxy receipt")
	}
	if f.r.Metrics.TCPConnections.Load() != 1 || f.r.Metrics.RXBytes.Load() == 0 || f.r.Metrics.TXBytes.Load() == 0 || budget.Enabled() {
		t.Fatal("fixture relay metrics missing or fleet changed")
	}
	if f.unchanged() != f.before {
		t.Fatal("ordinary registry changed")
	}
}
