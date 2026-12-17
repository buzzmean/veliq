package clientservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestExitProxyOwnershipMatrix(t *testing.T) {
	const addr = "127.0.0.1:23456"
	single := wp.OwnerProxyState{Flags: 3, Server: addr}
	pair := authorityFixedState(addr)
	pair.Bypass = ""
	store := authorityFixedState(addr)
	altStore := store
	altStore.Server = addr
	foreign := single
	foreign.Server = "127.0.0.1:25456"
	bypass := pair
	bypass.Bypass = "user.invalid"
	disabled := pair
	disabled.Flags = 1
	pac := wp.OwnerProxyState{Flags: 5, PAC: "https://proxy.invalid/office.pac"}
	for _, tc := range []struct {
		name             string
		saved, actual    wp.OwnerProxyState
		previous         *wp.OwnerProxyState
		restore, depends bool
	}{
		{"same", pair, pair, nil, true, true},
		{"pair-to-single", pair, single, nil, true, true},
		{"single-to-pair", single, pair, nil, true, true},
		{"pending-previous", foreign, single, &pair, true, true},
		{"changed-port", pair, foreign, nil, false, false},
		{"foreign-pac", pair, pac, nil, false, false},
		{"changed-bypass", pair, bypass, nil, false, true},
		{"manually-disabled", pair, disabled, nil, false, true},
		{"same-store", store, store, nil, true, true},
		{"store-normalized", store, altStore, nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, withJournal := range []bool{true, false} {
				path, _, state, exchange := authorityLeaseFixture(t)
				original := *state
				dir := filepath.Dir(path)
				c := New(context.Background())
				defer c.Close()
				c.BrowserOwnerSID = "owner"
				c.customPath = filepath.Join(dir, "profiles.json")
				path = c.authorityLeasePath()
				calls := 0
				c.browser.authority.exchange = func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
					if q.Desired != nil {
						calls++
						if !ValidLegacyRestore(*q.Expected, *q.Desired) || *q.Expected != tc.actual || *q.Desired != original {
							t.Fatal("not a full restore")
						}
					}
					return exchange(ctx, q)
				}
				ep := ownerAuthorityEndpoints{Version: 1, Owner: "owner", Primary: addr}
				if tc.previous != nil {
					ep.Primary = foreign.Server
					ep.Compatibility = []string{addr}
				}
				if err := writeAuthorityEndpoints(dir, ep); err != nil {
					t.Fatal(err)
				}
				if withJournal {
					if err := writeOwnerProxyLease(path, ownerProxyLease{Version: 1, Owner: "owner", Original: original, Installed: tc.saved, Previous: tc.previous}); err != nil {
						t.Fatal(err)
					}
				}
				*state = tc.actual
				for attempt := 0; attempt < 2; attempt++ {
					err := c.RestoreOwnerBrowserProxy()
					_, stErr := os.Stat(path)
					switch {
					case withJournal && tc.restore:
						if err != nil || calls != 1 || *state != original || !os.IsNotExist(stErr) {
							t.Fatal("restore", attempt, calls, err)
						}
					case withJournal:
						if !errors.Is(err, errOwnerProxyForeign) || calls != 0 || *state != tc.actual || stErr != nil {
							t.Fatal("conflict lost", attempt, err)
						}
					default:
						if calls != 0 || *state != tc.actual || !os.IsNotExist(stErr) || tc.depends != errors.Is(err, recoveryMissing) {
							t.Fatal("port is not ownership", attempt, err)
						}
					}
				}
			}
		})
	}
}

func TestExitProxyNoNormalizationWithoutWitness(t *testing.T) {
	for _, mode := range []string{"missing", "different", "local-only", "malformed", "ports", "case", "extra", "unknown-fields"} {
		t.Run(mode, func(t *testing.T) {
			path, _, state, exchange := authorityLeaseFixture(t)
			original := *state
			const addr = "127.0.0.1:23456"
			wanted := authorityFixedState(addr)
			if err := acquireOwnerProxyState(context.Background(), path, "owner", wanted, exchange); err != nil {
				t.Fatal(err)
			}
			state.Server = addr
			ep := ownerAuthorityEndpoints{Version: 1, Owner: "owner", Primary: addr}
			switch mode {
			case "different":
				ep.Primary = "127.0.0.1:23654"
			case "local-only":
				ep.LocalOnly = true
			case "malformed":
				state.Server = "http=" + addr + ";" + addr
			case "ports":
				state.Server = "http=" + addr + ";https=127.0.0.1:23654"
			case "case":
				state.Server = "HTTP=" + addr + ";https=" + addr
			case "extra":
				state.Server = wanted.Server + ";ftp=" + addr
			case "unknown-fields":
				state.Flags |= 8
			}
			if mode != "missing" {
				if err := writeAuthorityEndpoints(filepath.Dir(path), ep); err != nil {
					t.Fatal(err)
				}
			}
			if *state == original {
				t.Fatal("invalid fixture")
			}
			before := *state
			if err := releaseOwnerProxy(context.Background(), path, "owner", exchange); !errors.Is(err, errOwnerProxyForeign) || *state != before {
				t.Fatal("normalization exceeded scope", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("lost witness")
			}
		})
	}
}

func TestExitProxyConcurrentWriteAndLostResponse(t *testing.T) {
	for _, mode := range []string{"before-compare", "after-write", "lost-response", "session", "journal-replaced"} {
		t.Run(mode, func(t *testing.T) {
			path, _, state, exchange := authorityLeaseFixture(t)
			original := *state
			if err := acquireOwnerProxyState(context.Background(), path, "owner", authorityFixedState("127.0.0.1:23456"), exchange); err != nil {
				t.Fatal(err)
			}
			calls := 0
			fail := true
			x := func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if fail && mode == "session" {
					return wp.OwnerProxyState{}, errOwnerSessionUnavailable
				}
				if fail && mode == "journal-replaced" && q.Desired == nil {
					if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if q.Desired != nil {
					if fail && mode == "before-compare" {
						state.Bypass = "foreign"
					}
					actual, err := exchange(ctx, q)
					if err != nil {
						return actual, err
					}
					calls++
					if fail && mode == "after-write" {
						state.Bypass = "foreign"
					}
					if fail && mode == "lost-response" {
						return wp.OwnerProxyState{}, context.DeadlineExceeded
					}
					return actual, nil
				}
				return exchange(ctx, q)
			}
			err := releaseOwnerProxy(context.Background(), path, "owner", x)
			if err == nil {
				t.Fatal("lost evidence reported success")
			}
			if _, err = os.Stat(path); err != nil {
				t.Fatal("journal discarded")
			}
			fail = false
			err = releaseOwnerProxy(context.Background(), path, "owner", x)
			switch mode {
			case "lost-response", "session":
				if err != nil || calls != 1 || *state != original {
					t.Fatal("retry wrote twice or lost original", err, calls)
				}
			case "journal-replaced":
				if err == nil || calls != 0 {
					t.Fatal("modified after replacement")
				}
			default:
				if err == nil || state.Bypass != "foreign" {
					t.Fatal("overwrote other writer")
				}
			}
		})
	}
}
