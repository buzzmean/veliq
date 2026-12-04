package clientservice

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/ipc"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestClubBypassAndOffIPC(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	p := profiles.Profile{ID: "hot", Name: "club", Executables: []string{`C:\Games\game.exe`}, Mode: profiles.Manual, RelayID: "VPS-01", Fallback: flowpolicy.Required, Custom: true}
	if err := c.Profiles.Upsert(p); err != nil {
		t.Fatal(err)
	}
	id := wp.ProcessIdentity{PID: 42, CreationTime: 5, Path: p.Executables[0]}
	tuple := policyTuple("tcp", 443)
	b := &hotBackendFixture{id: id, tuple: tuple}
	c.Backend = b
	s, err := ipc.New("0123456789abcdef0123456789abcdef", c.Handle)
	if err != nil { t.Fatal(err) }
	command := func(nonce, method, body string) {
		t.Helper()
		now := time.Now()
		resp := s.Execute(context.Background(), ipc.Request{Version: ipc.Version, ID: nonce, Token: s.Token, SentAt: now, Method: method, Payload: json.RawMessage(body)}, now)
		if !resp.OK { t.Fatal(method, resp.Code, resp.Error) }
	}
	command("enable", "optimize", `{"enabled":true}`)
	if !b.ready || c.Classify(id, tuple).Route.RelayID != "VPS-01" { t.Fatal("не активирован контрольный маршрут") }
	for _, peer := range []string{"10.1.2.3:443", "172.16.0.1:443", "192.168.10.1:443", "169.254.1.2:443", "127.0.0.1:80", "224.1.2.3:443", "255.255.255.255:443", "[ff02::1]:443", "[fe80::1]:443", "203.0.113.1:3260"} {
		x := tuple
		x.Destination = netip.MustParseAddrPort(peer)
		d := c.Classify(id, x)
		if d.Block || !d.Route.Direct() || d.Local != nil || d.GameUDP != nil || d.Deferred { t.Fatal(peer, d.Policy) }
	}
	command("disable", "optimize", `{"enabled":false}`)
	if b.ready || c.Measurements.Active.Load() || !c.Classify(id, tuple).Route.Direct() { t.Fatal("OFF оставил перехват") }
	command("after-off", "status", "{}")
}
