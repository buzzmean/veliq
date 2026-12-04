package clientservice

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	wp "github.com/buzzmean/veliq/platform/windows"
	"golang.org/x/sys/windows"
)

func TestWindowsV1InactiveOwnerCleanupWinINET(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("VELIQ_TEST_INACTIVE_PROXY_RECOVERY") != "1" {
		t.Skip("disposable GitHub-hosted owner WinINET fixture only")
	}
	worker := os.Getenv("VELIQ_TEST_OWNER_WORKER")
	if !filepath.IsAbs(worker) {
		t.Fatal("absolute compiled worker required")
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := u.User.Sid.String()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	clean := func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		return exchangeOwnerProxyWithBinary(ctx, q, worker)
	}
	blank, err := clean(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil || !freeOwnerProxy(blank) {
		t.Fatalf("runner owner proxy is not vacant: error=%v", err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	inactive := wp.OwnerProxyState{Flags: 1, Server: addr}
	installed := authorityFixedState(addr)
	defer func() {
		rb, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		actual, err := clean(rb, wp.OwnerProxyCommand{Owner: owner})
		if err != nil {
			t.Errorf("final fixture check: %v", err)
			return
		}
		if actual == blank {
			return
		}
		if inactiveOwnerProxyAddress(actual) != addr && actual != (wp.OwnerProxyState{Flags: 1}) && !matchesLeaseProxyOnRelease(actual, installed) {
			t.Error("foreign state observed; fixture restoration refused")
			return
		}
		restored, err := clean(rb, wp.OwnerProxyCommand{Owner: owner, Expected: &actual, Desired: &blank})
		if err != nil || restored != blank {
			t.Errorf("runner original not restored: %v", err)
		}
	}()
	seeded, err := clean(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &blank, Desired: &inactive})
	if err != nil || seeded != inactive {
		t.Fatalf("runner does not retain exact inactive fixture: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "browser-owner-proxy.json")
	canonical := wp.OwnerProxyState{Flags: 1}
	lost := func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		actual, err := clean(ctx, q)
		if err == nil && q.Desired != nil && *q.Desired == canonical {
			return wp.OwnerProxyState{}, errors.New("FIXTURE_LOST_SUCCESSFUL_WRITE_REPLY")
		}
		return actual, err
	}
	if err = cleanInactiveOwnerProxy(ctx, dir, owner, addr, lost); err == nil {
		t.Fatal("lost reply not detected")
	}
	actual, err := clean(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil || actual != inactive {
		t.Fatalf("lost reply did not automatically restore exact dormant original: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed attempt journal still present")
	}
	if err = cleanInactiveOwnerProxy(ctx, dir, owner, addr, clean); err != nil {
		t.Fatal(err)
	}
	actual, err = clean(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil || actual != canonical {
		t.Fatalf("explicit cleanup did not leave DIRECT: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("cleanup fabricated an active lease")
	}
	if err = acquireOwnerProxyState(ctx, path, owner, installed, clean); err != nil {
		t.Fatal(err)
	}
	j, err := readOwnerProxyLease(path, owner)
	if err != nil || j == nil || j.Version != 1 || j.Original != canonical || j.Installed != installed {
		t.Fatal("not compatible stock v1 lease", err)
	}
	actual, err = clean(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil || actual != installed {
		t.Fatalf("explicit apply not confirmed: %v", err)
	}
	if chrome := os.Getenv("VELIQ_TEST_CHROME"); chrome != "" {
		chromiumUsesOwnerProxy(t, chrome, l)
	}
	if err = releaseOwnerProxy(ctx, path, owner, clean); err != nil {
		t.Fatal(err)
	}
	actual, err = clean(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil || actual != canonical {
		t.Fatalf("stock release did not restore canonical DIRECT: %v", err)
	}
	t.Log("LAB ONLY: real x64 owner WinINET, lost-reply compensation, clean DIRECT and stock v1 apply/release verified")
}

func chromiumUsesOwnerProxy(t *testing.T, chrome string, listener net.Listener) {
	t.Helper()
	if !filepath.IsAbs(chrome) {
		t.Fatal("absolute hosted Chrome path required")
	}
	arrived := make(chan struct{}, 1)
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.IsAbs() && r.URL.Host == "veliq-owner-proof.invalid" && r.URL.Path == "/same-owner-wininet" {
			_, _ = w.Write([]byte("<title>native owner proxy proof</title>"))
			select {
			case arrived <- struct{}{}:
			default:
			}
			return
		}
		http.Error(w, "fixture has no external upstream", 403)
	})}
	go s.Serve(listener)
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, chrome, "--headless=new", "--disable-gpu",
		"--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--no-first-run",
		"--no-default-browser-check", "--disable-features=HttpsUpgrades,OptimizationHints,MediaRouter,AutofillServerCommunication",
		"--user-data-dir="+t.TempDir(), "--dump-dom", "http://veliq-owner-proof.invalid/same-owner-wininet")
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-arrived:
		cancel()
		<-done
		t.Log("LAB ONLY: same-user Chrome sent absolute HTTP request via stock WinINET proxy, without explicit proxy flags")
	case err := <-done:
		select {
		case <-arrived:
			t.Log("LAB ONLY: same-user Chrome sent absolute HTTP request via stock WinINET proxy, without explicit proxy flags")
		default:
			t.Fatalf("Chrome did not use configured system proxy: %v", err)
		}
	case <-ctx.Done():
		<-done
		t.Fatal("Chrome system proxy request not observed")
	}
}
