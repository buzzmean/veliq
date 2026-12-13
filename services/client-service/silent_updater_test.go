package clientservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/release"
	"github.com/buzzmean/veliq/core/routing"
	"github.com/buzzmean/veliq/core/security"
)

func silentReleaseFixture(t *testing.T, domain string, corrupt bool) (*updater, *atomic.Int32) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("signed setup fixture")
	m := release.Manifest{Build: 120, Version: "0.3.120", Commit: "0123456789abcdef0123456789abcdef01234567", SetupSize: int64(len(data)), SetupSHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	envelope, err := security.Sign(domain, "vps-1", key, m)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/latest":
			fmt.Fprintf(w, `{"assets":[{"name":%q,"browser_download_url":"http://%s/manifest"},{"name":%q,"browser_download_url":"http://%s/setup"}]}`, release.SilentManifestAsset, r.Host, release.SetupAsset, r.Host)
		case "/manifest":
			w.Write(envelope)
		case "/setup":
			if corrupt {
				w.Write(make([]byte, len(data)))
			} else {
				w.Write(data)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := newTestUpdater(t, srv, pub, "100")
	u.dir = filepath.Join(u.dir, "VELIQ")
	c := Controller{}
	c.configureSilentUpdater(u, Manifest{SilentAutoUpdaterV1: true})
	u.managedPolicy = func() (bool, error) { return true, nil }
	u.silent.safe = func() bool { return false }
	return u, &requests
}

func TestAutoUpdaterDownload(t *testing.T) {
	for _, tc := range []struct {
		name, domain, want string
		corrupt            bool
	}{
		{"valid", release.SilentDomain, "", false},
		{"corrupt", release.SilentDomain, "UPDATE_DOWNLOAD_MISMATCH", true},
		{"legacySignature", release.Domain, "UPDATE_SIGNATURE_INVALID", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, _ := silentReleaseFixture(t, tc.domain, tc.corrupt)
			var before string
			u.silent.safe = func() bool { before = u.silentStatus().State; return false }
			u.check(context.Background())
			if got := u.silentStatus().LastError; got != tc.want {
				t.Fatal(got)
			}
			if tc.want == "" {
				if before != "ready_to_apply" || filepath.Base(filepath.Dir(u.readyPath)) != "staging" {
					t.Fatal(before, u.readyPath)
				}
				if ok, err := fileMatches(u.readyPath, u.ready); !ok || err != nil {
					t.Fatal(err)
				}
			} else {
				staged, _ := filepath.Glob(filepath.Join(u.dir, "updates", "staging", "*"))
				if len(staged) != 0 {
					t.Fatal(staged)
				}
			}
		})
	}
}

func TestAutoUpdaterSafeWindow(t *testing.T) {
	u, requests := silentReleaseFixture(t, release.SilentDomain, false)
	c := Controller{Engine: routing.New(4), antiCheat: newAntiCheat(Manifest{AntiCheatSafeModeV1: true})}
	c.Engine.GameQoS = routing.NewLocalQoS(20)
	idle := true
	u.silent.safe = func() bool { return c.windowClear(func() bool { return idle }) }
	launched := 0
	u.launchManaged = func(string) error { launched++; return nil }
	check := func(state string) {
		t.Helper()
		u.check(context.Background())
		if s := u.silentStatus(); s.State != state {
			t.Fatal(s)
		}
	}
	c.Engine.GameQoS.GameActivity(time.Now())
	check("waiting_safe_window")
	c.Engine.GameQoS.Hold(true)
	flow, err := c.Engine.OpenUDP(context.Background(), routing.Flow{Voice: true, Source: netip.MustParseAddrPort("127.0.0.1:14123"), Destination: netip.MustParseAddrPort("127.0.0.1:14124")})
	if err != nil {
		t.Fatal(err)
	}
	check("waiting_safe_window")
	flow.Close()
	c.antiCheat.view.Store(&AntiCheatStatus{Unloaded: true})
	check("waiting_safe_window")
	c.antiCheat.view.Store(&AntiCheatStatus{})
	idle = false
	check("waiting_safe_window")
	if launched != 0 || claimedOrUnreadable(u.attemptPath(120)) {
		t.Fatal("ранняя установка")
	}
	idle = true
	check("applying")
	if launched != 1 || requests.Load() != 3 {
		t.Fatal(launched, requests.Load())
	}
}

func TestAutoUpdaterCompletePartialAndDeferral(t *testing.T) {
	u, requests := silentReleaseFixture(t, release.SilentDomain, false)
	dir := filepath.Join(u.dir, "updates", "staging")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "VELIQ-Setup-110.exe")
	for _, name := range []string{stale, filepath.Join(dir, "VELIQ-Setup-120.exe.part")} {
		if err := os.WriteFile(name, []byte("signed setup fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	u.silent.safe = func() bool { return true }
	launches := 0
	u.launchManaged = func(string) error { launches++; return nil }
	u.check(context.Background())
	if launches != 1 || requests.Load() != 2 || claimedOrUnreadable(stale) {
		t.Fatal(launches, requests.Load())
	}
	// Точно так же Setup освобождает попытку, если при второй проверке начался звонок.
	if err := os.Remove(u.attemptPath(120)); err != nil {
		t.Fatal(err)
	}
	u.silentExited()
	if u.silentStatus().State != "waiting_safe_window" {
		t.Fatal(u.silentStatus())
	}
	u.check(context.Background())
	if launches != 2 || requests.Load() != 2 {
		t.Fatal(launches, requests.Load())
	}
}

func TestSilentUpdaterDisabled(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
	defer srv.Close()
	u := newUpdater(nil, t.TempDir(), nil)
	original := u.api
	c := Controller{}
	c.configureSilentUpdater(u, Manifest{SilentUpdateReleaseURL: srv.URL})
	if u.silent != nil || u.api != original || n.Load() != 0 {
		t.Fatal("выключенная опция изменила планировщик")
	}
}

func TestSilentUpdaterApplyAndRollback(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("интеграция с Windows PowerShell")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			u, _ := silentReleaseFixture(t, release.SilentDomain, false)
			u.silent.safe = func() bool { return true }
			u.launchManaged = func(string) error {
				// Проверяем канонизацию пути стенда так же, как при коротком TEMP runner.
				sandbox := filepath.Dir(u.dir) + string(os.PathSeparator) + "unused" + string(os.PathSeparator) + ".."
				cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(root, "tests", "windows-tools", "silent-update-fixture.ps1"), "-Repository", root, "-Sandbox", sandbox, "-Mode", mode)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("helper: %v\n%s", err, out)
				}
				return nil
			}
			u.check(context.Background())
			// На старте заменённая или восстановленная служба читает ту же защищённую ФС.
			restarted := newUpdater(u.keys, u.dir, nil)
			restarted.current = u.current
			restarted.api = u.api
			restarted.managedPolicy = u.managedPolicy
			restarted.silent = &silentUpdateManager{dir: u.dir, safe: func() bool { return true }}
			restarted.launchManaged = func(string) error { t.Fatal("повторная установка"); return nil }
			if mode == "commit" {
				restarted.current = 120
				restarted.status.Current = "120"
			}
			restarted.check(context.Background())
			status := restarted.silentStatus()
			if mode == "commit" && (status.State != "idle" || status.RollbackCount != 0 || status.PendingVersion != "") {
				t.Fatal(status)
			}
			if mode == "rollback" && (status.State != "rolled_back" || status.RollbackCount != 1 || status.LastError != "UPDATE_READINESS_TIMEOUT") {
				t.Fatal(status)
			}
			if _, err := os.Stat(u.attemptPath(120)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSilentStartupPermissionWithoutNetwork(t *testing.T) {
	u, requests := silentReleaseFixture(t, release.SilentDomain, false)
	for _, tc := range []struct {
		allowed, club, untrusted bool
		reason                   string
	}{
		{true, false, false, ""},
		{false, false, false, "UPDATE_POLICY_REQUIRED"},
		{false, true, false, "CLUB_IMAGE_MANAGED"},
		{false, false, true, "UPDATE_POLICY_UNTRUSTED"},
	} {
		u.isClub = func() bool { return tc.club }
		u.managedPolicy = func() (bool, error) {
			if tc.untrusted {
				return false, os.ErrPermission
			}
			return tc.allowed, nil
		}
		u.status = u.initialSilentStatus()
		got := u.silentStatus()
		if requests.Load() != 0 || got.Enabled != tc.allowed || got.LastError != tc.reason || !got.LastCheck.IsZero() || !u.status.Checked.IsZero() {
			t.Fatal(tc, got)
		}
		if !tc.allowed && (got.State != "disabled" || u.snapshot().State != "DISABLED") {
			t.Fatal(got)
		}
		if tc.allowed && got.State != "pending_check" {
			t.Fatal(got)
		}
	}
}

func TestSilentFailedAttemptKeepsRollbackState(t *testing.T) {
	s := silentUpdateManager{readAt: time.Now(), rollbackBuild: 120, rollbackReason: "UPDATE_READINESS_TIMEOUT", rollbackCount: 1}
	got := s.status(UpdateStatus{Managed: true, Current: "100", Available: 120, State: "INSTALL_FAILED", Error: "UPDATE_AUTO_ATTEMPT_RECORDED"})
	if got.State != "rolled_back" || got.LastError != "UPDATE_READINESS_TIMEOUT" || !got.Enabled {
		t.Fatal(got)
	}
}

func TestSilentPermissionChangesWithoutRestart(t *testing.T) {
	u, requests := silentReleaseFixture(t, release.SilentDomain, false)
	enabled := false
	u.managedPolicy = func() (bool, error) { return enabled, nil }
	u.status = u.initialSilentStatus()
	for _, want := range []bool{false, true, false} {
		enabled = want
		v := u.displayStatus()
		if !v.PolicyKnown || v.Managed != want || u.silentStatus().Enabled != want || (v.State == "DISABLED") == want || requests.Load() != 0 || u.snapshot().State != "DISABLED" {
			t.Fatal(v)
		}
	}
	u.managedPolicy = func() (bool, error) { return false, os.ErrPermission }
	if v := u.displayStatus(); v.PolicyKnown || v.Managed || v.Error != "UPDATE_POLICY_UNTRUSTED" {
		t.Fatal(v)
	}
}
