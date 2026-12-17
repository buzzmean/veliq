package clientservice

import (
	"context"
	"testing"

	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestNetworkClientsOutsideAutomaticCapture(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.enabled = true
	preferGameRelay(c)
	for _, exe := range []string{"ExitLag.exe", "exitlagservice.EXE", "ExitLagService64.exe", "XRAY.exe", "sing-box.exe", "OpenVPN.exe", "wireguard.exe"} {
		id := wp.ProcessIdentity{PID: 70, CreationTime: 71, Path: "C:\\Program Files\\Client\\" + exe}
		if _, ok := discoveredApplication(id); ok {
			t.Fatal("recursive capture", exe)
		}
		for _, tuple := range []wp.Tuple{destTuple("tcp", "203.0.113.1", 443), destTuple("tcp", "203.0.113.1", 80), destTuple("udp", "203.0.113.1", 443)} {
			d := c.Classify(id, tuple)
			if d.Deferred || d.OpenDeferred != nil || d.Flow.ApplicationID != "" || d.Block || d.BlockOnFailure || !d.Route.Direct() || d.Route.Local() {
				t.Fatalf("%s captured: %+v", exe, d)
			}
		}
	}
	id := wp.ProcessIdentity{PID: 89, CreationTime: 90, Path: "C:/apps/ExitLag.exe"}
	p := profiles.Profile{ID: "operator", Name: "Operator", Executables: []string{id.Path}, Mode: profiles.Block, Custom: true}
	if err := c.Profiles.Upsert(p); err != nil {
		t.Fatal(err)
	}
	if d := c.Classify(id, destTuple("tcp", "203.0.113.1", 443)); !d.Block || d.Flow.ApplicationID != p.ID {
		t.Fatal("explicit block lost", d)
	}
	for exe, profile := range map[string]string{"Discord.exe": "discord", "chatgpt.exe": "chatgpt-desktop"} {
		id.Path = "C:/ExitLag/" + exe
		if d := c.Classify(id, destTuple("tcp", "203.0.113.1", 443)); d.Flow.ApplicationID != profile {
			t.Fatal("built-in profile lost", exe)
		}
	}
	for _, exe := range []string{"another-exitlag.exe", "anything.exe", "codex.exe", "WinStore.App.exe"} {
		id.Path = "C:/ExitLag/" + exe
		d := c.Classify(id, destTuple("tcp", "203.0.113.1", 443))
		if !d.Deferred || d.OpenDeferred == nil {
			t.Fatal("unrelated app lost discovery", exe)
		}
	}
}
