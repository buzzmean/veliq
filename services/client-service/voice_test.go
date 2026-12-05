package clientservice

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestVoiceSelectionAndQoS(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{VoiceAntiRobotingV1: on, LocalGameQoSV1: true})
		defer c.Close()
		c.enabled = true
		path := `C:\Apps\Discord.exe`
		p := profiles.Profile{ID: "discord", Name: "Discord", Executables: []string{path}, Mode: profiles.Auto}
		if err := c.Profiles.Upsert(p); err != nil {
			t.Fatal(err)
		}
		id := wp.ProcessIdentity{PID: 7, CreationTime: 8, Path: path}
		now := time.Now()
		network := strings.Repeat("a", 64)
		c.network.Store(&wp.NetworkContext{ObservedAt: now, Fingerprint: network})
		for _, node := range []struct {
			id          string
			base, delta time.Duration
		}{{"fast", 15, 20}, {"steady", 32, 2}} {
			for round := range 4 {
				at := now.Add(time.Duration(round-4) * time.Second)
				m := optimizer.RouteMeasurement{RouteID: node.id, RouteAddress: node.id + ":443", Network: network, Available: true, ObservedAt: at, RTT: node.base * time.Millisecond, Samples: 8}
				for i := range 8 {
					m.Probes = append(m.Probes, optimizer.ProbeSample{At: at.Add(time.Duration(i) * time.Millisecond), RTT: (node.base + time.Duration(i%2)*node.delta) * time.Millisecond, Outcome: optimizer.Reply})
				}
				c.Selector.Observe(m)
			}
			if got := c.Selector.Qualities(now)[node.id].Jitter; got != node.delta*time.Millisecond {
				t.Fatal(got)
			}
		}
		d := c.Classify(id, policyTuple("udp", 19323))
		if !d.ProbeDirect || !d.Route.Direct() || d.Flow.Voice != on || d.GameUDP != nil || c.Engine.GameQoS.Status().Active {
			t.Fatal("классификация", d)
		}
		if on && (d.Policy.RelayID != "steady" || d.Flow.UDPFakePrelude != 0) || !on && (d.Policy.RelayID != "VPS-01" || d.Flow.UDPFakePrelude != 6) {
			t.Fatal(d.Policy, d.Flow)
		}
		if c.Classify(id, policyTuple("udp", 443)).Flow.Voice || c.Classify(id, policyTuple("tcp", 19323)).Flow.Voice {
			t.Fatal("контрольный трафик")
		}
		c.Engine.GameQoS.GameActivity(now)
		if !c.Engine.GameQoS.Status().Active || c.bulkDownload(d.Flow) {
			t.Fatal("голос попал в pacing")
		}
		if on != (c.Snapshot().VoicePacketsRecovered != nil) {
			t.Fatal("статус")
		}
		ts := profiles.Profile{ID: "ts", Name: "TeamSpeak", Executables: []string{`C:\Apps\ts3client_win64.exe`}, Mode: profiles.Auto}
		if err := c.Profiles.Upsert(ts); err != nil {
			t.Fatal(err)
		}
		id.Path = ts.Executables[0]
		if v := c.Classify(id, wp.Tuple{Protocol: "udp", Source: netip.MustParseAddrPort("192.0.2.1:53123"), Destination: netip.MustParseAddrPort("203.0.113.1:9987")}); v.Flow.Voice != on || v.ProbeDirect != on || v.GameUDP != nil {
			t.Fatal("TeamSpeak", v)
		}
	}
}

func TestVoiceCleanDirectDuringGame(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{VoiceAntiRobotingV1: true, LocalGameQoSV1: true, LocalGameQoSMbps: 1})
	defer c.Close()
	c.enabled = true
	path := `C:\Apps\Discord.exe`
	if err := c.Profiles.Upsert(profiles.Profile{ID: "discord", Name: "Discord", Executables: []string{path}, Mode: profiles.Auto}); err != nil {
		t.Fatal(err)
	}
	d := c.Classify(wp.ProcessIdentity{PID: 7, CreationTime: 8, Path: path}, policyTuple("udp", 19323))
	if !d.Flow.Voice || !d.ProbeDirect || d.GameUDP != nil {
		t.Fatal(d)
	}
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	d.Flow.Destination = origin.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stream, err := c.Engine.OpenAdaptiveUDP(ctx, d.Flow, d.Policy.RelayID, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	data := make([]byte, 160)
	var buf [512]byte
	for i := range 4 {
		if i == 2 {
			if c.Engine.GameQoS.Status().Active {
				t.Fatal("голос активировал игровой QoS")
			}
			c.Engine.GameQoS.GameActivity(time.Now())
		}
		data[0] = byte(i + 1)
		if err := stream.Send(data); err != nil {
			t.Fatal(err)
		}
		origin.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, peer, err := origin.ReadFromUDP(buf[:])
		if err != nil || !bytes.Equal(data, buf[:n]) {
			t.Fatal("лишний или повреждённый пакет", n, err)
		}
		if _, err = origin.WriteToUDP(data, peer); err != nil {
			t.Fatal(err)
		}
		b, err := stream.Receive(ctx)
		if err != nil || !bytes.Equal(data, b) {
			t.Fatal(err)
		}
	}
	origin.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, _, err := origin.ReadFromUDP(buf[:]); err == nil {
		t.Fatal("лишняя дейтаграмма")
	}
	if q := c.Engine.GameQoS.Status(); !q.Active || q.PacedBytes != 0 {
		t.Fatal(q)
	}
}
