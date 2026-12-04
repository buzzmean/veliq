package clientservice

import (
	"context"
	"errors"
	"os"
	"testing"

	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestReleaseFixedProxyOwnership(t *testing.T) {
	const bare = "127.0.0.1:51035"
	const mapped = "http=127.0.0.1:51035;https=127.0.0.1:51035"
	fixed := func(value string) wp.OwnerProxyState { return wp.OwnerProxyState{Flags: 3, Server: value} }
	for _, tc := range []struct {
		name      string
		current   wp.OwnerProxyState
		recorded  string
		previous  bool
		noLease   bool
		badOwner  bool
		wantWrite bool
	}{
		{name: "Windows Settings bare", current: fixed(bare), recorded: mapped, wantWrite: true},
		{name: "Windows Settings explicit", current: fixed(mapped), recorded: bare, wantWrite: true},
		{name: "previous endpoint", current: fixed(bare), recorded: mapped, previous: true, wantWrite: true},
		{name: "wrong port", current: fixed("127.0.0.1:51036"), recorded: mapped},
		{name: "wrong host", current: fixed("192.0.2.1:51035"), recorded: mapped},
		{name: "foreign manual", current: fixed("proxy.example:8080"), recorded: mapped},
		{name: "foreign PAC", current: wp.OwnerProxyState{Flags: 5, PAC: "https://proxy.example/proxy.pac"}, recorded: mapped},
		{name: "flags differ", current: wp.OwnerProxyState{Flags: 11, Server: bare}, recorded: mapped},
		{name: "bypass differs", current: wp.OwnerProxyState{Flags: 3, Server: bare, Bypass: "<local>"}, recorded: mapped},
		{name: "PAC differs", current: wp.OwnerProxyState{Flags: 3, Server: bare, PAC: "https://proxy.example/proxy.pac"}, recorded: mapped},
		{name: "asymmetric HTTPS", current: fixed("http=127.0.0.1:51035;https=127.0.0.1:51036"), recorded: mapped},
		{name: "missing HTTPS label", current: fixed("http=127.0.0.1:51035;127.0.0.1:51035"), recorded: mapped},
		{name: "extra protocol", current: fixed(mapped + ";socks=127.0.0.1:51035"), recorded: mapped},
		{name: "no lease", current: fixed(bare), recorded: mapped, noLease: true},
		{name: "wrong owner", current: fixed(bare), recorded: mapped, badOwner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path, _, state, exchange := authorityLeaseFixture(t)
			original := *state
			*state = tc.current
			lease := ownerProxyLease{Version: 1, Owner: "owner", Original: original, Installed: fixed(tc.recorded)}
			if tc.previous {
				previous := lease.Installed
				lease.Previous, lease.Installed = &previous, fixed("127.0.0.1:51036")
			}
			if tc.badOwner {
				lease.Owner = "another-owner"
			}
			if !tc.noLease {
				if err := writeOwnerProxyLease(path, lease); err != nil {
					t.Fatal(err)
				}
			}
			writes := 0
			err := releaseOwnerProxy(ctx, path, "owner", func(ctx context.Context, cmd wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if cmd.Desired != nil {
					writes++
					if cmd.Expected == nil || *cmd.Expected != tc.current || *cmd.Desired != original {
						t.Fatal("not comparing and restoring complete snapshots")
					}
				}
				return exchange(ctx, cmd)
			})
			if tc.wantWrite {
				if err != nil || writes != 1 || *state != original {
					t.Fatalf("owned proxy not restored: state=%#v, writes=%d, err=%v", *state, writes, err)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("restored journal not removed")
				}
			} else {
				if *state != tc.current || writes != 0 {
					t.Fatal("foreign or unproven proxy changed")
				}
				if !tc.noLease && !tc.badOwner && !errors.Is(err, errOwnerProxyForeign) {
					t.Fatalf("expected foreign proxy refusal, got %v", err)
				}
				if (tc.badOwner && err == nil) || (tc.noLease && err != nil) {
					t.Fatalf("wrong journal admission result: %v", err)
				}
			}
		})
	}
}

func TestReleaseFixedProxyStillRejectsConcurrentChange(t *testing.T) {
	path, _, state, exchange := authorityLeaseFixture(t)
	original := *state
	*state = wp.OwnerProxyState{Flags: 3, Server: "127.0.0.1:51035"}
	if err := writeOwnerProxyLease(path, ownerProxyLease{
		Version: 1, Owner: "owner", Original: original, Installed: authorityFixedState(state.Server),
	}); err != nil {
		t.Fatal(err)
	}
	foreign := wp.OwnerProxyState{Flags: 5, PAC: "https://proxy.example/proxy.pac"}
	err := releaseOwnerProxy(context.Background(), path, "owner", func(ctx context.Context, cmd wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		if cmd.Desired != nil {
			*state = foreign
		}
		return exchange(ctx, cmd)
	})
	if err == nil || *state != foreign {
		t.Fatal("concurrent change not preserved")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("journal unexpectedly discarded", err)
	}
}
