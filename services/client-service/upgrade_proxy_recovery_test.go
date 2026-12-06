package clientservice

import (
	"context"
	"net"
	"path/filepath"
	"testing"
)

func TestUpgradeProxyClearsLegacyPACWithoutLease(t *testing.T) {
	path, pac, state, exchange := authorityLeaseFixture(t)
	dir := filepath.Dir(path)
	if err := writeAuthorityEndpoints(dir, ownerAuthorityEndpoints{Version: 1, Owner: "owner", Primary: authorityAddress(pac)}); err != nil {
		t.Fatal(err)
	}
	state.Flags = 5
	state.PAC = pac
	state.Server = ""
	if err := releaseOwnerProxy(context.Background(), path, "owner", exchange); err != nil {
		t.Fatal(err)
	}
	if state.PAC != "" || state.Server != "" || state.Flags&6 != 0 {
		t.Fatal(*state)
	}
}

func TestUpgradeProxyBindFailureRestoresOwner(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	path, _, state, exchange := authorityLeaseFixture(t)
	c.customPath = filepath.Join(filepath.Dir(path), "profiles.json")
	c.BrowserOwnerSID = "owner"
	c.browser.authority.exchange = exchange
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	original := *state
	if err := acquireOwnerProxyState(context.Background(), c.authorityLeasePath(), "owner", authorityFixedState(listener.Addr().String()), exchange); err != nil {
		t.Fatal(err)
	}
	if err := c.RestoreOwnerAuthorityListener(); err == nil {
		t.Fatal("ожидалась ошибка занятого порта")
	}
	if *state != original {
		t.Fatal("WinINET остался на неработающем прокси", *state)
	}
}

func TestUpgradeProxyWatchdogPreservesLiveAndClearsDead(t *testing.T) {
	path, _, state, exchange := authorityLeaseFixture(t)
	dir := filepath.Dir(path)
	path = filepath.Join(dir, "browser-owner-proxy.json")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	original := *state
	if err := acquireOwnerProxyState(context.Background(), path, "owner", authorityFixedState(listener.Addr().String()), exchange); err != nil {
		t.Fatal(err)
	}
	installed := *state
	m := Manifest{StateDirectory: dir, OwnerSID: "owner"}
	if err := cleanupDeadOwnerProxy(context.Background(), m, exchange); err != nil {
		t.Fatal(err)
	}
	if *state != installed {
		t.Fatal("живой прокси сброшен при недоступном IPC")
	}
	listener.Close()
	if err := cleanupDeadOwnerProxy(context.Background(), m, exchange); err != nil {
		t.Fatal(err)
	}
	if *state != original {
		t.Fatal("мёртвый прокси не очищен")
	}
}
