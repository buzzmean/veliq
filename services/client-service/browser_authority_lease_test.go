package clientservice

import (
	"context"
	"errors"
	wp "github.com/buzzmean/veliq/platform/windows"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func authorityLeaseFixture(t *testing.T) (string, string, *wp.OwnerProxyState, ownerProxyExchange) {
	t.Helper()
	pac, err := authorityPAC("127.0.0.1:12345", "0123456789abcdef", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	state := &wp.OwnerProxyState{Flags: 9, Bypass: "original-disabled-bypass"}
	exchange := func(_ context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		if q.Owner != "owner" {
			return wp.OwnerProxyState{}, errors.New("wrong owner")
		}
		if q.Desired != nil {
			if *state != *q.Expected {
				return *state, errors.New("foreign changed")
			}
			*state = *q.Desired
		}
		return *state, nil
	}
	return filepath.Join(t.TempDir(), "lease.json"), pac, state, exchange
}

func TestOptimizeOffReleasesOwnerProxyAndApps(t *testing.T) {
	c, backend, _ := safeFixture(t, false)
	path, _, state, exchange := authorityLeaseFixture(t)
	c.customPath = filepath.Join(filepath.Dir(path), "profiles.json")
	c.BrowserOwnerSID = "S-1-5-32-544"
	c.browser.authority.exchange = func(ctx context.Context, cmd wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		if cmd.Owner != c.BrowserOwnerSID {
			t.Fatal(cmd.Owner)
		}
		cmd.Owner = "owner"
		return exchange(ctx, cmd)
	}
	original := *state
	if err := acquireOwnerProxyState(context.Background(), c.authorityLeasePath(), c.BrowserOwnerSID, authorityFixedState("127.0.0.1:23456"), c.browser.authority.exchange); err != nil {
		t.Fatal(err)
	}
	c.recentApps["chrome"] = time.Now()
	if len(c.Snapshot().ActiveApps) == 0 {
		t.Fatal("missing active fixture")
	}
	_, err := c.handleOptimize(context.Background(), []byte(`{"enabled":false}`))
	if err != nil || *state != original || backend.ready.Load() || len(c.Snapshot().ActiveApps) != 0 {
		t.Fatal(err, *state, c.Snapshot().ActiveApps)
	}
}

func TestStaleOwnerProxyWithoutLease(t *testing.T) {
	path, _, state, exchange := authorityLeaseFixture(t)
	dir := filepath.Dir(path)
	ep := ownerAuthorityEndpoints{Version: 1, Owner: "owner", Primary: "127.0.0.1:23456"}
	if err := writeAuthorityEndpoints(dir, ep); err != nil {
		t.Fatal(err)
	}
	for _, flags := range []uint32{1, 3} {
		*state = authorityFixedState(ep.Primary)
		state.Flags = flags
		before := *state
		if err := releaseOwnerProxy(context.Background(), path, "owner", exchange); !errors.Is(err, recoveryMissing) || *state != before {
			t.Fatal("address alone authorized a write", err)
		}
	}
	foreign := authorityFixedState("127.0.0.1:23457")
	*state = foreign
	if err := releaseOwnerProxy(context.Background(), path, "owner", exchange); err != nil || *state != foreign {
		t.Fatal(state, err)
	}
}
func TestAuthorityLeaseRestoresFullOriginalAndPreservesForeign(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "restore", true: "foreign"}[foreign], func(t *testing.T) {
			path, pac, state, exchange := authorityLeaseFixture(t)
			original := *state
			if err := acquireOwnerProxy(context.Background(), path, "owner", pac, exchange); err != nil {
				t.Fatal(err)
			}
			if authorityAddress(state.PAC) != "127.0.0.1:12345" {
				t.Fatal("owned PAC endpoint missing")
			}
			if err := acquireOwnerProxy(context.Background(), path, "owner", pac, exchange); err != nil {
				t.Fatal("idempotent", err)
			}
			if foreign {
				state.PAC = "https://foreign.invalid/proxy.pac"
			}
			before := *state
			err := releaseOwnerProxy(context.Background(), path, "owner", exchange)
			if foreign {
				if err == nil || *state != before {
					t.Fatal("foreign proxy changed")
				}
				return
			}
			if err != nil || *state != original {
				t.Fatal("full original not restored", err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("journal not removed")
			}
		})
	}
}
func TestAuthorityLeaseCrashBeforeDuringAndAfterUpdate(t *testing.T) {
	for _, stage := range []string{"before-first-write", "after-first-write", "before-update", "after-update"} {
		t.Run(stage, func(t *testing.T) {
			path, pac, state, exchange := authorityLeaseFixture(t)
			original := *state
			crash := func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
				if q.Desired != nil {
					if stage == "after-first-write" || stage == "after-update" {
						_, _ = exchange(ctx, q)
					}
					return wp.OwnerProxyState{}, errors.New("simulated process death")
				}
				return exchange(ctx, q)
			}
			if stage == "before-update" || stage == "after-update" {
				if err := acquireOwnerProxy(context.Background(), path, "owner", pac, exchange); err != nil {
					t.Fatal(err)
				}
				pac, _ = authorityPAC("127.0.0.1:12345", "new-epoch", []string{"new-guard.invalid"}, false)
			}
			if err := acquireOwnerProxy(context.Background(), path, "owner", pac, crash); err == nil {
				t.Fatal("simulated crash ignored")
			}
			if err := releaseOwnerProxy(context.Background(), path, "owner", exchange); err != nil || *state != original {
				t.Fatal("crash left owned proxy", err)
			}
		})
	}
}
func TestAuthorityLeaseRefusesForeignAndCorruptJournalBeforeMutation(t *testing.T) {
	for _, scenario := range []string{"foreign-pac", "foreign-manual", "corrupt", "other-owner", "write-failed"} {
		t.Run(scenario, func(t *testing.T) {
			path, pac, state, exchange := authorityLeaseFixture(t)
			switch scenario {
			case "foreign-pac":
				state.PAC = "https://foreign.invalid"
			case "foreign-manual":
				state.Server = "127.0.0.1:8"
				state.Flags = 3
			case "corrupt":
				os.WriteFile(path, []byte(`{`), 0600)
			case "other-owner":
				other := ownerProxyLease{Version: 1, Owner: "other", Original: *state, Installed: wp.OwnerProxyState{Flags: 5, PAC: pac}}
				writeOwnerProxyLease(path, other)
			case "write-failed":
				path = filepath.Join(path, "missing", "lease.json")
			}
			before := *state
			if err := acquireOwnerProxy(context.Background(), path, "owner", pac, exchange); err == nil || *state != before {
				t.Fatal("unsafe mutation")
			}
		})
	}
}

func TestAuthorityLeaseSettlesConfirmedTransition(t *testing.T) {
	for _, stage := range []string{"confirmed", "resume-installed", "resume-previous"} {
		t.Run(stage, func(t *testing.T) {
			path, _, state, exchange := authorityLeaseFixture(t)
			ctx := context.Background()
			first := authorityFixedState("127.0.0.1:23456")
			second := authorityFixedState("127.0.0.1:23457")
			original := *state
			if err := acquireOwnerProxyState(ctx, path, "owner", first, exchange); err != nil {
				t.Fatal(err)
			}
			want, stale := second, first
			if stage == "confirmed" {
				if err := acquireOwnerProxyState(ctx, path, "owner", second, exchange); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := writeOwnerProxyLease(path, ownerProxyLease{Version: 1, Owner: "owner", Original: original, Installed: second, Previous: &first}); err != nil {
					t.Fatal(err)
				}
				if stage == "resume-previous" {
					want, stale = first, second
				}
				*state = want
				if err := acquireOwnerProxyState(ctx, path, "owner", want, exchange); err != nil {
					t.Fatal(err)
				}
			}
			*state = stale
			if err := releaseOwnerProxy(ctx, path, "owner", exchange); !errors.Is(err, errOwnerProxyForeign) || *state != stale {
				t.Fatal("stale endpoint overwritten")
			}
			lease, err := readOwnerProxyLease(path, "owner")
			if err != nil || lease == nil || lease.Installed != want || lease.Previous != nil || lease.Original != original {
				t.Fatal("lease not settled")
			}
			*state = want
			if err := releaseOwnerProxy(ctx, path, "owner", exchange); err != nil || *state != original {
				t.Fatal("original not restored")
			}
		})
	}
}
