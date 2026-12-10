package clientservice

import (
	"context"
	wp "github.com/buzzmean/veliq/platform/windows"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreDeliveryBypassIsNarrowAndLeaseRecognized(t *testing.T) {
	s := authorityFixedState("127.0.0.1:23456")
	if !ownedAuthorityProxy(s) {
		t.Fatal("new lease rejected")
	}
	entries := map[string]bool{}
	for _, v := range strings.Split(s.Bypass, ";") {
		entries[v] = true
	}
	for _, v := range []string{"gameguard.ac", "*.gameguard.ac", "*.mp.microsoft.com", "*.commerce.microsoft.com", "*.windowsupdate.com", "*.msftconnecttest.com", "login.live.com", "device.login.microsoftonline.com", "store-images.s-microsoft.com", "watson.events.data.microsoft.com"} {
		if !entries[v] {
			t.Fatal("missing compatibility scope", v)
		}
	}
	for _, v := range []string{"*", "<local>", "*.microsoft.com", "*.com", "*.live.com"} {
		if entries[v] {
			t.Fatal("bypass exceeds Store scope", v)
		}
	}
	s.Bypass = storeDeliveryProxyBypass
	if !ownedAuthorityProxy(s) {
		t.Fatal("0.3.876 lease rejected")
	}
	s.Bypass = storeDeliveryProxyBypassV1
	if !ownedAuthorityProxy(s) {
		t.Fatal("previous Store lease rejected")
	}
	s.Bypass = ""
	if !ownedAuthorityProxy(s) {
		t.Fatal("legacy lease rejected")
	}
	s.Bypass = storeDeliveryProxyBypass + ";example.com"
	if ownedAuthorityProxy(s) {
		t.Fatal("foreign bypass adopted")
	}
}

func TestStoreDeliveryLeaseRestoresOriginalAndPreservesForeignEdit(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "restore", true: "foreign"}[foreign], func(t *testing.T) {
			original := wp.OwnerProxyState{Flags: 1, Bypass: "intranet.example"}
			state := original
			exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if q.Desired != nil {
					state = *q.Desired
				}
				return state, nil
			}
			path := filepath.Join(t.TempDir(), "lease.json")
			if err := acquireOwnerProxyState(context.Background(), path, "fixture", authorityFixedState("127.0.0.1:23456"), exchange); err != nil {
				t.Fatal(err)
			}
			if state.Bypass != original.Bypass+";"+compatibilityProxyBypass {
				t.Fatal("original bypass lost while active", state)
			}
			if err := acquireOwnerProxyState(context.Background(), path, "fixture", authorityFixedState("127.0.0.1:23456"), exchange); err != nil {
				t.Fatal("journal reload failed", err)
			}
			if foreign {
				state.Bypass += ";foreign.example"
			}
			before := state
			err := releaseOwnerProxy(context.Background(), path, "fixture", exchange)
			if foreign {
				if state != before {
					t.Fatal("foreign state overwritten")
				}
			} else if err != nil || state != original {
				t.Fatal("original not restored", err)
			}
		})
	}
}
