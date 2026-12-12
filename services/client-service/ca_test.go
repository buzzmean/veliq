package clientservice

import (
	"context"
	wp "github.com/buzzmean/veliq/platform/windows"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const prior883 = storeDeliveryProxyBypassV1 + ";store-images.s-microsoft.com;watson.events.data.microsoft.com"

func TestGVSExactCA883(t *testing.T) {
	state := authorityFixedState("127.0.0.1:23456")
	if state.Bypass != prior883+";status.geotrust.com;cdp.geotrust.com" {
		t.Fatal("expected exactly two additional names")
	}
	if !ownedAuthorityProxy(state) {
		t.Fatal("new lease rejected")
	}
	for _, extra := range []string{";*.geotrust.com", ";rex-gvs.prod.demonware.net", ";chatgpt.com", ";*.com", ";foreign.invalid"} {
		bad := state
		bad.Bypass += extra
		if ownedAuthorityProxy(bad) {
			t.Fatal("unrecognized extension accepted")
		}
	}
	if strings.Contains(state.Bypass, "*.geotrust.com") {
		t.Fatal("wildcard")
	}
}
func TestGVSUpgrade883(t *testing.T) {
	for _, old := range []string{"", storeDeliveryProxyBypassV1, prior883} {
		for _, foreign := range []bool{false, true} {
			ctx := context.Background()
			original := wp.OwnerProxyState{Flags: 1, Bypass: "private.invalid"}
			state := original
			exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if q.Desired != nil {
					if q.Expected == nil || *q.Expected != state {
						t.Fatal("wrong expectation")
					}
					state = *q.Desired
				}
				return state, nil
			}
			path := filepath.Join(t.TempDir(), "lease.json")
			desired := authorityFixedState("127.0.0.1:23456")
			first := desired
			first.Bypass = old
			if err := acquireOwnerProxyState(ctx, path, "fixture", first, exchange); err != nil {
				t.Fatal(err)
			}
			if err := acquireOwnerProxyState(ctx, path, "fixture", desired, exchange); err != nil {
				t.Fatal(err)
			}
			if state != desired {
				t.Fatal("wrong state")
			}
			if _, err := readOwnerProxyLease(path, "fixture"); err != nil {
				t.Fatal(err)
			}
			if foreign {
				state.Bypass += ";outside.invalid"
			}
			before := state
			err := releaseOwnerProxy(ctx, path, "fixture", exchange)
			if foreign {
				if state != before {
					t.Fatal("foreign changed")
				}
			} else if state != original || err != nil {
				t.Fatal("restore", err)
			}
		}
	}
}

func TestUpdateLeaseRelease(t *testing.T) {
	for _, mode := range []string{"absent", "before", "after", "already-restored", "foreign", "offline", "corrupt", "readback"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "lease.json")
			original := wp.OwnerProxyState{Flags: 1, Bypass: "private.invalid"}
			candidate := authorityFixedState("127.0.0.1:23456")
			previous := candidate
			previous.Bypass = storeDeliveryProxyBypassV2
			state := candidate
			lease := &ownerProxyLease{Version: 1, Owner: "fixture", Original: original, Installed: candidate, Previous: &previous}
			switch mode {
			case "before":
				state = previous
			case "already-restored":
				state = original
			case "foreign":
				state.Bypass += ";outside.invalid"
			case "corrupt":
				lease.Installed.Bypass += ";outside.invalid"
			}
			if mode != "absent" {
				if err := writeOwnerProxyLease(path, *lease); err != nil {
					t.Fatal(err)
				}
			}
			initial := state
			calls, writes := 0, 0
			exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				calls++
				if mode == "offline" {
					return wp.OwnerProxyState{}, errOwnerSessionUnavailable
				}
				if q.Desired != nil {
					writes++
					if q.Expected == nil || *q.Expected != state || *q.Desired != original {
						t.Fatal("unexpected update")
					}
					if mode != "readback" {
						state = *q.Desired
					}
				}
				return state, nil
			}
			err := releaseUpdateLease(ctx, path, "fixture", exchange)
			switch mode {
			case "offline", "foreign", "corrupt", "readback":
				if err == nil || state != initial {
					t.Fatal("must fail without overwriting")
				}
				if _, err := os.Stat(path); err != nil {
					t.Fatal("missing recovery journal")
				}
				if mode != "readback" && writes != 0 {
					t.Fatal("unexpected write")
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if mode != "absent" && state != original {
					t.Fatal("restore")
				}
				if (mode == "absent" && calls != 0) || (mode == "already-restored" && writes != 0) {
					t.Fatal("unexpected mutation")
				}
				if err := releaseUpdateLease(ctx, path, "fixture", exchange); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("not released")
				}
			}
		})
	}
}
