package clientservice

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/gameudp"
	"github.com/buzzmean/veliq/core/routing"
)

func TestGameQoSManifestAndActivity(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{LocalGameQoSV1: on})
		path := `C:\Games\TslGame.exe`
		e := c.newGameLadder(path)
		e.Configure(path, true)
		e.SetReason("")
		if (c.Engine.GameQoS != nil) != on || (e.OnGameActivity != nil) != on || (c.Engine.BulkDownload != nil) != on {
			t.Fatal(on)
		}
		start := time.Now().Add(-4 * time.Second)
		f, err := e.Open(gameudp.Key{Application: path, PID: 42, Birth: 7, Network: strings.Repeat("b", 64), Source: netip.MustParseAddrPort("192.0.2.1:51000"), Destination: netip.MustParseAddrPort("18.157.46.1:7766")}, start)
		if err != nil {
			t.Fatal(err)
		}
		e.Outgoing(f, 400, start)
		e.Tick(start)
		if on && c.Engine.GameQoS.Status().Active {
			t.Fatal("однонаправленная попытка")
		}
		for i := range 8 {
			at := start.Add(time.Duration(i) * 500 * time.Millisecond)
			e.Outgoing(f, 70, at)
			e.Reply(f, 120, at)
		}
		e.Tick(time.Now())
		if on && !c.Engine.GameQoS.Status().Active {
			t.Fatal("двусторонний игровой поток")
		}
		c.SetConfirmedWANOffline(true)
		if on && c.Engine.GameQoS.Status().Active {
			t.Fatal("OfflineHold")
		}
		c.Close()
	}
}
func TestLocalQoSClasses(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{LocalGameQoSV1: true})
	defer c.Close()
	c.ControlPlaneURL = "https://control.test"
	lan := []netip.Prefix{netip.MustParsePrefix("45.1.1.0/24")}
	c.qosLAN.Store(&lan)
	for _, tc := range []struct {
		proto, dst, host string
		bulk             bool
	}{
		{"tcp", "93.184.215.14:443", "download.test", true}, {"udp", "93.184.215.14:27015", "", false}, {"udp", "93.184.215.14:9987", "", false}, {"tcp", "93.184.215.14:53", "", false}, {"tcp", "93.184.215.14:443", "control.test", false}, {"tcp", "127.0.0.1:80", "", false}, {"tcp", "192.168.1.9:443", "", false}, {"tcp", "45.1.1.19:443", "", false}, {"tcp", "[fe80::1]:443", "", false}, {"tcp", "1.1.1.1:443", "", false},
	} {
		f := routing.Flow{Protocol: tc.proto, Destination: netip.MustParseAddrPort(tc.dst), OriginDomain: tc.host, PID: 42, ProcessPath: "browser.exe", ApplicationID: "browser"}
		if got := c.bulkDownload(f); got != tc.bulk {
			t.Fatal(tc, got)
		}
	}
}

type qosPipeRelay struct {
	routing.Relay
	stream net.Conn
}

func (p qosPipeRelay) OpenTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return p.stream, nil
}
func TestLocalQoSManagedDownload(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{LocalGameQoSV1: true, LocalGameQoSMbps: 8})
	defer c.Close()
	src, server := net.Pipe()
	defer server.Close()
	c.Engine.SetRelay("test", qosPipeRelay{stream: src})
	f := routing.Flow{PID: 7, ProcessPath: "browser.exe", ApplicationID: "browser", Source: netip.MustParseAddrPort("127.0.0.1:53123"), Destination: netip.MustParseAddrPort("93.184.215.14:443"), PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: "test"}, BlockOnFailure: true}}
	conn, err := c.Engine.OpenTCP(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c.Engine.GameQoS.GameActivity(time.Now())
	data := bytes.Repeat([]byte{0x5a}, 640<<10)
	go func() { _, _ = server.Write(data); server.Close() }()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(len(got), err)
	}
	if stats := c.Engine.GameQoS.Status(); stats.PacedBytes == 0 || !stats.Active {
		t.Fatal(stats)
	}
}
