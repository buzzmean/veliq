package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorityV1InactiveCleanupBeforeNormalLease(t *testing.T) {
	ctx := context.Background()
	const address = "127.0.0.1:12345"
	for _, tc := range []struct {
		name, mode         string
		state              wp.OwnerProxyState
		wantWrites         int
		wantClean, pending bool
	}{
		{"bare", "", wp.OwnerProxyState{Flags: 1, Server: address}, 1, true, false},
		{"symmetric", "", wp.OwnerProxyState{Flags: 1, Server: authorityFixedState(address).Server}, 1, true, false},
		{"lost reply", "lost", wp.OwnerProxyState{Flags: 1, Server: address}, 2, false, false},
		{"foreign race", "foreign", wp.OwnerProxyState{Flags: 1, Server: address}, 1, false, true},
		{"rollback CAS lost race", "race", wp.OwnerProxyState{Flags: 1, Server: address}, 2, false, true},
		{"foreign port", "", wp.OwnerProxyState{Flags: 1, Server: "127.0.0.1:23456"}, 0, false, false},
		{"foreign bypass", "", wp.OwnerProxyState{Flags: 1, Server: address, Bypass: "foreign"}, 0, false, false},
		{"PAC", "", wp.OwnerProxyState{Flags: 1, Server: address, PAC: "https://foreign.invalid"}, 0, false, false},
		{"WPAD", "", wp.OwnerProxyState{Flags: 9, Server: address}, 0, false, false},
		{"active", "", wp.OwnerProxyState{Flags: 3, Server: address}, 0, false, false},
		{"extra protocol", "", wp.OwnerProxyState{Flags: 1, Server: authorityFixedState(address).Server + ";socks=" + address}, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			current, writes := tc.state, 0
			foreign := wp.OwnerProxyState{Flags: 3, Server: "127.0.0.1:23456", Bypass: "foreign"}
			exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if q.Owner != "owner" {
					t.Fatal("wrong owner")
				}
				if q.Desired == nil {
					return current, nil
				}
				writes++
				if writes == 2 && tc.mode == "race" {
					current = foreign
				}
				if q.Expected == nil || *q.Expected != current {
					return current, errors.New("state changed")
				}
				if writes == 1 {
					j, err := readInactiveOwnerCleanup(dir, "owner")
					if err != nil || j == nil || j.Confirmed || j.Original != tc.state || *q.Desired != (wp.OwnerProxyState{Flags: 1}) {
						t.Fatal("cleanup consent and dormant original not durable before CAS", err)
					}
				}
				current = *q.Desired
				if writes == 1 {
					if tc.mode == "foreign" {
						current = foreign
						return wp.OwnerProxyState{}, errors.New("lost reply")
					}
					if tc.mode == "lost" || tc.mode == "race" {
						return wp.OwnerProxyState{}, errors.New("lost reply")
					}
				}
				return current, nil
			}
			if err := cleanInactiveOwnerProxy(ctx, dir, "owner", address, exchange); (err == nil) != tc.wantClean {
				t.Fatal(err)
			}
			if writes != tc.wantWrites {
				t.Fatalf("writes=%d want %d", writes, tc.wantWrites)
			}
			if _, err := os.Stat(filepath.Join(dir, "browser-owner-proxy.json")); !os.IsNotExist(err) {
				t.Fatal("cleanup fabricated an active lease")
			}
			j, err := readInactiveOwnerCleanup(dir, "owner")
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantClean {
				if current != (wp.OwnerProxyState{Flags: 1}) || j == nil || !j.Confirmed || j.Original != tc.state {
					t.Fatal("did not preserve exact dormant snapshot and leave clean DIRECT")
				}
			} else if tc.pending {
				if j == nil || j.Confirmed || current != foreign {
					t.Fatal("ambiguous pending was not preserved")
				}
				if err = cleanInactiveOwnerProxy(ctx, dir, "owner", address, exchange); err == nil || writes != tc.wantWrites || current != foreign {
					t.Fatal("later explicit attempt overwrote foreign state")
				}
			} else if current != tc.state || j != nil {
				t.Fatal("unexpected state/journal after refusal")
			}
		})
	}
}

func TestAuthorityV1StartupCrashBoundariesAndSidecarIsolation(t *testing.T) {
	ctx := context.Background()
	for _, phase := range []string{"before cleanup CAS", "after cleanup CAS", "after v1 applied", "corrupt optional sidecar"} {
		t.Run(phase, func(t *testing.T) {
			c := New(ctx)
			defer c.Close()
			dir := t.TempDir()
			c.customPath = filepath.Join(dir, "profiles.json")
			c.BrowserOwnerSID = "owner"
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := l.Addr().String()
			l.Close()
			if err = writeAuthorityEndpoints(dir, ownerAuthorityEndpoints{Version: 1, Owner: "owner", Primary: address}); err != nil {
				t.Fatal(err)
			}
			dormant := wp.OwnerProxyState{Flags: 1, Server: address}
			canonical := wp.OwnerProxyState{Flags: 1}
			installed := authorityFixedState(address)
			current, writes := dormant, 0
			j := ownerCleanup{Version: 1, Owner: "owner", Original: dormant}
			leasePath := filepath.Join(dir, "browser-owner-proxy.json")
			if phase == "corrupt optional sidecar" {
				if err = os.WriteFile(filepath.Join(dir, ownerCleanupFile), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err = writeInactiveOwnerCleanup(dir, j); err != nil {
				t.Fatal(err)
			}
			if phase == "after cleanup CAS" {
				current = canonical
			}
			if phase == "after v1 applied" || phase == "corrupt optional sidecar" {
				current = installed
				if err = writeOwnerProxyLease(leasePath, ownerProxyLease{Version: 1, Owner: "owner", Original: canonical, Installed: installed}); err != nil {
					t.Fatal(err)
				}
			}
			if err = c.RestoreOwnerAuthorityListener(); err != nil {
				t.Fatal("ordinary boot could not bind exact listener", err)
			}
			if !c.browser.authority.server.Snapshot().Listening || c.browser.authority.server.Address() != address {
				t.Fatal("wrong exact boot listener")
			}
			exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if q.Desired != nil {
					if *q.Expected != current {
						return current, errors.New("changed")
					}
					current = *q.Desired
					writes++
				}
				return current, nil
			}
			handled, err := maintainInactiveOwnerCleanup(ctx, dir, "owner", exchange)
			if err != nil {
				t.Fatal(err)
			}
			switch phase {
			case "before cleanup CAS":
				if !handled || writes != 0 || current != dormant {
					t.Fatal("pre-CAS mutated")
				}
			case "after cleanup CAS":
				if !handled || writes != 1 || current != dormant {
					t.Fatal("not exact compensation")
				}
			default:
				if handled || writes != 0 || current != installed {
					t.Fatal("optional sidecar interfered with active v1 lease")
				}
				if err = acquireOwnerProxyState(ctx, leasePath, "owner", installed, exchange); err != nil || writes != 0 {
					t.Fatal("v1 reproof changed WinINET", err)
				}
			}
			c.BrowserOwnerSID = ""
		})
	}
}

func TestAuthorityV1InactiveCleanupRequiresExactNativeChrome(t *testing.T) {
	for _, tc := range []struct {
		name, transport string
		mode            profiles.Mode
		exes            []string
		want            bool
	}{
		{"Chrome", "native", profiles.Auto, []string{`C:\Chrome\chrome.exe`}, true},
		{"Edge", "native", profiles.Auto, []string{"msedge.exe"}, false},
		{"mixed", "native", profiles.Auto, []string{"chrome.exe", "msedge.exe"}, false},
		{"mixed game", "native", profiles.Auto, []string{"chrome.exe", "game.exe"}, false},
		{"manual", "native", profiles.Manual, []string{"chrome.exe"}, false},
		{"non-native", "", profiles.Auto, []string{"chrome.exe"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := inactiveOwnerRecoveryChromeProfile(profiles.Profile{Mode: tc.mode, BrowserTransport: tc.transport, Executables: tc.exes}); got != tc.want {
				t.Fatalf("got %t want %t", got, tc.want)
			}
		})
	}
}
