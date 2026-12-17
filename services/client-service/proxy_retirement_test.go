package clientservice

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestNoSystemProxyOnFreshStartupRecheckPauseAndStop(t *testing.T) {
	for _, active := range []bool{false, true} {
		c, _, _ := safeFixture(t, true)
		c.customPath = filepath.Join(t.TempDir(), "profiles.json")
		c.BrowserOwnerSID = "owner"
		c.settings.Automatic = true
		c.activation.networkBlocked.Store(!active)
		calls := 0
		unexpected := func(context.Context, wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
			calls++
			return wp.OwnerProxyState{}, errOwnerProxyForeign
		}
		c.browser.authority.exchange = unexpected
		for i := 0; i < 4; i++ {
			c.retryBrowserAuthority(true)
			status := c.authorityStatus()
			if status.Applied || status.LocalReady != active {
				t.Fatalf("active=%v system=%v listener=%v", active, status.Applied, status.LocalReady)
			}
		}
		if !active && c.browser.authority.server != nil {
			t.Fatal("listener before activation")
		}
		if active {
			c.antiCheat.observe(c, time.Now(), []string{"cod.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			c.retryBrowserAuthority(true)
			c.stopBrowserProxyListeners()
		}
		if err := c.releaseBrowserAuthority(); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(c.customPath)
		if _, err := os.Stat(c.authorityLeasePath()); !os.IsNotExist(err) {
			t.Fatal("created a WinINET lease")
		}
		if err := cleanupDeadOwnerProxy(c.ctx, Manifest{StateDirectory: dir, OwnerSID: "owner"}, unexpected); err != nil {
			t.Fatal(err)
		}
		if err := releaseOwnerProxy(c.ctx, c.authorityLeasePath(), "owner", unexpected); err != nil {
			t.Fatal(err)
		}
		if calls != 0 {
			t.Fatalf("WinINET contacted %d times", calls)
		}
	}
}

func TestProxyMigrationRetriesOwnerThenRetiresOnce(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	path, _, state, exchange := authorityLeaseFixture(t)
	dir := filepath.Dir(path)
	c.customPath = filepath.Join(dir, "profiles.json")
	c.BrowserOwnerSID = "owner"
	c.settings.Automatic = true
	original := *state
	installed := authorityFixedState(endpointAddress(t))
	if err := acquireOwnerProxyState(c.ctx, c.authorityLeasePath(), "owner", installed, exchange); err != nil {
		t.Fatal(err)
	}
	if err := prepareAuthorityEndpoints(dir, "owner", ""); err != nil {
		t.Fatal(err)
	}
	mounted := false
	reads, writes := 0, 0
	c.browser.authority.exchange = func(ctx context.Context, cmd wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		if !mounted {
			return wp.OwnerProxyState{}, errOwnerSessionUnavailable
		}
		if cmd.Desired != nil {
			writes++
			if *cmd.Desired != original || *cmd.Expected != installed {
				t.Fatal("unexpected proxy write")
			}
		} else {
			reads++
		}
		return exchange(ctx, cmd)
	}
	c.activation.networkBlocked.Store(true)
	c.retryBrowserAuthority(true)
	if *state != installed || c.browser.authority.server != nil {
		t.Fatal("before logon")
	}
	mounted = true
	c.retryBrowserAuthority(true)
	if *state != original || c.browser.authority.server != nil || c.authorityStatus().Applied {
		t.Fatal("migration before activation")
	}
	*state = installed // a later user change to the same address
	c.activation.networkBlocked.Store(false)
	for i := 0; i < 2; i++ {
		c.retryBrowserAuthority(true)
	}
	if err := c.releaseBrowserAuthority(); err != nil {
		t.Fatal(err)
	}
	if !(*state == installed && reads == 2 && writes == 1) {
		t.Fatalf("restored more than once reads=%d writes=%d", reads, writes)
	}
}
