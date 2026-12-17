package clientservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/release"
	"github.com/buzzmean/veliq/core/security"
)

func updateFixture(t *testing.T, build uint64, signer ed25519.PrivateKey, setup []byte) *httptest.Server {
	t.Helper()
	return updateVersionFixture(t, build, fmt.Sprintf("0.3.%d", build), signer, setup, false)
}

func updateVersionFixture(t *testing.T, build uint64, version string, signer ed25519.PrivateKey, setup []byte, silent bool) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(setup)
	domain, asset := release.Domain, release.ManifestAsset
	if silent {
		domain, asset = release.SilentDomain, release.SilentManifestAsset
	}
	signed, e := security.Sign(domain, "vps-1", signer, release.Manifest{Build: build, Version: version, Commit: "0123456789abcdef0123456789abcdef01234567", SetupSize: int64(len(setup)), SetupSHA256: hex.EncodeToString(sum[:])})
	if e != nil {
		t.Fatal(e)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			fmt.Fprintf(w, `{"assets":[{"name":%q,"browser_download_url":%q},{"name":%q,"browser_download_url":%q}]}`, asset, srv.URL+"/m", release.SetupAsset, srv.URL+"/s")
		case "/m":
			w.Write(signed)
		case "/s":
			http.ServeContent(w, r, "VELIQ-Setup.exe", time.Time{}, bytes.NewReader(setup))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestUpdater(t *testing.T, srv *httptest.Server, trusted ed25519.PublicKey, current string) (*updater, *[]string) {
	t.Helper()
	old := BuildSequence
	BuildSequence = current
	t.Cleanup(func() { BuildSequence = old })
	var launched []string
	u := newUpdater(map[string]ed25519.PublicKey{"vps-1": trusted}, t.TempDir(), func(p string) error { launched = append(launched, p); return nil })
	// Model a personal installation. Managed and silent fixtures supply their
	// own policy, independently of the account running the tests.
	u.managedPolicy = func() (bool, error) { return false, nil }
	u.api = srv.URL + "/latest"
	u.http = srv.Client()
	return u, &launched
}

func checkPersonalUpdate(t *testing.T, u *updater, launched *[]string, build uint64) {
	t.Helper()
	u.check(t.Context())
	s := u.snapshot()
	want := filepath.Join(u.dir, "updates", fmt.Sprintf("VELIQ-Setup-%d.exe", build))
	if s.State != "READY" || s.Error != "" || s.Managed || s.Available != build || u.ready.Build != build ||
		u.readyPath != want || len(*launched) != 0 {
		t.Fatalf("expected personal build %d ready without a launch, got %+v path=%q launches=%d", build, s, u.readyPath, len(*launched))
	}
	if ok, err := fileMatches(want, u.ready); err != nil || !ok {
		t.Fatalf("ready file does not match signed manifest: %v", err)
	}
}

func TestUpdaterWaitsForOwnerAndInstallsOnlyOnce(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	setup := []byte("MZ fixture setup")
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, setup), pub, "100")
	u.check(context.Background())
	if len(*launched) != 0 || u.snapshot().State != "READY" {
		t.Fatalf("download installed without consent: %+v", u.snapshot())
	}
	u.check(context.Background())
	if len(*launched) != 0 {
		t.Fatal("repeated check installed without consent")
	}
	if err := u.install(120); err != nil {
		t.Fatal(err)
	}
	if len(*launched) != 1 || u.snapshot().State != "INSTALLING" {
		t.Fatalf("state %+v launched %v", u.snapshot(), *launched)
	}
	if raw, _ := os.ReadFile((*launched)[0]); string(raw) != string(setup) || filepath.Base((*launched)[0]) != "VELIQ-Setup-120.exe" {
		t.Fatal("downloaded setup mismatch")
	}
	u.check(context.Background())
	if len(*launched) != 1 || u.snapshot().State != "INSTALLING" {
		t.Fatalf("second check must not relaunch: %+v", u.snapshot())
	}
}

func TestUpdaterRejectsUntrustedSignatureAndOlderBuild(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, other, []byte("MZ evil")), pub, "100")
	u.check(context.Background())
	if s := u.snapshot(); len(*launched) != 0 || s.State != "CHECK_FAILED" || s.Error != "UPDATE_SIGNATURE_INVALID" {
		t.Fatalf("expected signature rejection without launch, got %+v launches=%d", s, len(*launched))
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	u2, launched2 := newTestUpdater(t, updateFixture(t, 90, key, []byte("MZ old")), key.Public().(ed25519.PublicKey), "100")
	u2.check(context.Background())
	if len(*launched2) != 0 || u2.snapshot().State != "UP_TO_DATE" {
		t.Fatalf("older build must not install: %+v", u2.snapshot())
	}
}

func TestUpdaterSkipsClubImageAndDeveloperBuild(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	srv := updateFixture(t, 120, key, []byte("MZ"))
	dev, launched := newTestUpdater(t, srv, key.Public().(ed25519.PublicKey), "0")
	dev.check(context.Background())
	if len(*launched) != 0 || dev.snapshot().Error != "DEVELOPER_BUILD" {
		t.Fatalf("developer build updated: %+v", dev.snapshot())
	}
	club, launched2 := newTestUpdater(t, srv, key.Public().(ed25519.PublicKey), "100")
	os.WriteFile(filepath.Join(club.dir, "club-mode.json"), []byte(`{"enabled":true}`), 0o600)
	club.check(context.Background())
	if len(*launched2) != 0 || club.snapshot().Error != "CLUB_IMAGE_MANAGED" {
		t.Fatalf("club image updated: %+v", club.snapshot())
	}
}

func TestUpdaterResumesPartialDownload(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	setup := bytes.Repeat([]byte("VELIQ-setup-fixture-"), 4096)
	u, launched := newTestUpdater(t, updateFixture(t, 130, key, setup), pub, "100")
	dir := filepath.Join(u.dir, "updates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VELIQ-Setup-130.exe.part"), setup[:len(setup)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	checkPersonalUpdate(t, u, launched, 130)
	if err := u.install(130); err != nil {
		t.Fatal(err)
	}
	if len(*launched) != 1 {
		t.Fatalf("resume failed: %+v", u.snapshot())
	}
	if raw, _ := os.ReadFile((*launched)[0]); !bytes.Equal(raw, setup) {
		t.Fatal("resumed file differs")
	}
}

func TestUpdaterRecoversFullLengthPartBeforeRequestingRange(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	setup := []byte("MZ completed download")
	srv := updateFixture(t, 887, key, setup)
	for _, tc := range []struct {
		name string
		part []byte
	}{
		{"interrupted before rename", setup},
		{"wrong hash at full length", bytes.Repeat([]byte{'x'}, len(setup))},
		{"longer than manifest", append(bytes.Clone(setup), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, launched := newTestUpdater(t, srv, pub, "715")
			dir := filepath.Join(u.dir, "updates")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			part := filepath.Join(dir, "VELIQ-Setup-887.exe.part")
			if err := os.WriteFile(part, tc.part, 0600); err != nil {
				t.Fatal(err)
			}
			checkPersonalUpdate(t, u, launched, 887)
			if _, err := os.Stat(part); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial file still present: %v", err)
			}
			if err := u.install(887); err != nil || len(*launched) != 1 {
				t.Fatalf("failed to install verified setup: %v", err)
			}
			if got, err := os.ReadFile((*launched)[0]); err != nil || !bytes.Equal(got, setup) {
				t.Fatalf("unexpected installer contents: %v", err)
			}
		})
	}
}

func TestUpdaterPromotesOnlyRegularVerifiedPartWithoutNetwork(t *testing.T) {
	setup := []byte("MZ cached")
	sum := sha256.Sum256(setup)
	m := release.Manifest{Build: 887, SetupSize: int64(len(setup)), SetupSHA256: hex.EncodeToString(sum[:])}
	u := newUpdater(nil, t.TempDir(), nil)
	path := filepath.Join(u.dir, "updates", "VELIQ-Setup-887.exe")
	part := path + ".part"
	if err := os.MkdirAll(part, 0700); err != nil {
		t.Fatal(err)
	}
	// No download may remove a directory or require a URL for an intact file.
	if _, err := u.download(context.Background(), "", m, false); err == nil || err.Error() != "UPDATE_DOWNLOAD_INTERRUPTED" {
		t.Fatalf("expected local staging error: %v", err)
	}
	if err := os.Remove(part); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, setup, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := u.download(context.Background(), "", m, false)
	if err != nil || got != path {
		t.Fatalf("verified file was not promoted: %v", err)
	}
}

func TestUpdaterConsentDoesNotSurviveServiceRestart(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	srv := updateFixture(t, 120, key, []byte("MZ fixture"))
	u, launched := newTestUpdater(t, srv, pub, "100")
	checkPersonalUpdate(t, u, launched, 120)
	restarted := newUpdater(u.keys, u.dir, u.launch)
	restarted.api, restarted.http, restarted.managedPolicy = u.api, u.http, u.managedPolicy
	checkPersonalUpdate(t, restarted, launched, 120)
	if err := restarted.install(120); err != nil || len(*launched) != 1 {
		t.Fatalf("explicit install: %v", err)
	}
}

func TestUpdaterRejectsTamperedFileStaleConsentAndClubChange(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ fixture")), pub, "100")
	reject := func(build uint64, reason string) {
		t.Helper()
		if err := u.install(build); err == nil || err.Error() != reason || len(*launched) != 0 {
			t.Fatalf("install(%d): want %s, got %v launches=%d", build, reason, err, len(*launched))
		}
	}
	checkPersonalUpdate(t, u, launched, 120)
	reject(119, "UPDATE_NOT_READY")
	// Keep the signed length so the hash check must catch the change.
	if err := os.WriteFile(u.readyPath, []byte("MZ changed"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(120, "UPDATE_DOWNLOAD_MISMATCH")
	checkPersonalUpdate(t, u, launched, 120)
	if err := os.WriteFile(filepath.Join(u.dir, "club-mode.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(120, "CLUB_IMAGE_MANAGED")
}

func TestUpdaterPolicyReadFailureBlocksReadyInstall(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ fixture")), pub, "100")
	checkPersonalUpdate(t, u, launched, 120)
	u.managedPolicy = func() (bool, error) { return false, os.ErrPermission }
	if err := u.install(120); err == nil || err.Error() != "UPDATE_POLICY_UNTRUSTED" {
		t.Fatalf("expected policy read failure, got %v", err)
	}
	if s := u.snapshot(); s.State != "DISABLED" || s.Error != "UPDATE_POLICY_UNTRUSTED" || len(*launched) != 0 {
		t.Fatalf("policy failure: %+v launches=%d", s, len(*launched))
	}
}

func TestUpdaterDoubleClickAndRetryNeverAutoLaunch(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ fixture")), pub, "100")
	checkPersonalUpdate(t, u, launched, 120)
	// Let either click report a refusal even if it never reaches launch.
	ctx, unblock := context.WithTimeout(t.Context(), 5*time.Second)
	defer unblock()
	entered := make(chan struct{}, 2)
	launch := u.launch
	u.launch = func(string) error {
		entered <- struct{}{}
		<-ctx.Done()
		return errors.New("failure")
	}
	click := func() <-chan error {
		done := make(chan error, 1)
		go func() { done <- u.install(120) }()
		return done
	}
	first := click()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("first click returned before launch: %v", err)
	case <-ctx.Done():
		t.Fatal("first click did not reach launch")
	}
	select {
	case err := <-click():
		if err == nil || err.Error() != "UPDATE_BUSY" {
			t.Fatalf("second click: expected UPDATE_BUSY, got %v", err)
		}
	case <-entered:
		t.Fatal("second click launched another setup")
	case <-ctx.Done():
		t.Fatal("second click blocked during launch")
	}
	unblock()
	select {
	case err := <-first:
		if err == nil || err.Error() != "UPDATE_LAUNCH_FAILED" {
			t.Fatalf("first click: expected UPDATE_LAUNCH_FAILED, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first click did not return after launch failure")
	}
	if s := u.snapshot(); s.State != "INSTALL_FAILED" || s.Error != "UPDATE_LAUNCH_FAILED" {
		t.Fatal(s)
	}
	u.launch = launch
	checkPersonalUpdate(t, u, launched, 120)
	if err := u.install(120); err != nil || len(*launched) != 1 {
		t.Fatalf("explicit retry: %v launches=%d", err, len(*launched))
	}
	u.installExited()
	if u.snapshot().State != "INSTALL_FAILED" {
		t.Fatal("exited setup left old service INSTALLING")
	}
}

func TestUpdaterOwnerDispatchAndClubGuard(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ fixture")), pub, "100")
	u.check(context.Background())
	c := &Controller{}
	c.updater.Store(u)
	c.clubMode.Store(true)
	if _, err := c.HandleOwnerIPC(context.Background(), "update.install", []byte(`{"build":120}`)); err == nil {
		t.Fatal("club IPC allowed install")
	}
	c.clubMode.Store(false)
	if _, err := c.HandleOwnerIPC(context.Background(), "update.install", []byte(`{"build":120}`)); err != nil {
		t.Fatal(err)
	}
	if len(*launched) != 1 {
		t.Fatal("IPC did not dispatch install")
	}
}
func TestUpdateProgressAttemptOnlyForVerifiedLaunch(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ mock setup")), pub, "100")
	u.check(context.Background())
	if u.displayStatus().Attempt != "" {
		t.Fatal("attempt shown before launch")
	}
	if err := u.install(120); err != nil {
		t.Fatal(err)
	}
	first := u.displayStatus().Attempt
	if len(first) != 32 || strings.Trim(first, "abcdef0123456789") != "" {
		t.Fatal("display id")
	}
	if retry := u.retry(context.Background()); retry.State != "INSTALLING" || retry.Attempt != first {
		t.Fatal("changed attempt on repeated click")
	}
	u.installExited()
	if u.displayStatus().Attempt != "" || u.displayStatus().State != "INSTALL_FAILED" {
		t.Fatal("stale completion")
	}
	if retry := u.retry(context.Background()); retry.State != "INSTALL_FAILED" || len(*launched) != 1 {
		t.Fatal("retry replayed setup")
	}
	if err := u.install(120); err != nil {
		t.Fatal(err)
	}
	if id := u.displayStatus().Attempt; len(id) != 32 || id == first {
		t.Fatal("reused attempt")
	}
}
func TestUpdateProgressCheckingPrecedesRetry(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	u, launched := newTestUpdater(t, updateFixture(t, 120, key, []byte("MZ mock setup")), pub, "100")
	for _, stage := range []string{"DOWNLOAD_FAILED", "CHECK_FAILED"} {
		u.set(stage, "MOCK_ERROR", nil)
		if got := u.retry(context.Background()); got.State != "CHECKING" || got.Error != "" || got.Attempt != "" {
			t.Fatal(got)
		}
		u.op.Lock()
		got := u.displayStatus()
		u.op.Unlock()
		if got.State != "READY" || got.Downloaded == 0 || got.Total != got.Downloaded || len(*launched) != 0 {
			t.Fatal(got)
		}
	}
}

func TestUpdateStopInterruptsAndDrainsRetry(t *testing.T) {
	u, launched := managedUpdaterFixture(t)
	c := New(t.Context())
	c.updater.Store(u)
	u.allowed = c.updateAllowed
	entered, interrupted, releaseHTTP := make(chan struct{}), make(chan struct{}), make(chan struct{})
	transport := u.http.Transport
	u.http = &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/s" {
			return transport.RoundTrip(r)
		}
		close(entered)
		<-r.Context().Done()
		close(interrupted)
		<-releaseHTTP
		return nil, r.Context().Err()
	})}
	u.set("DOWNLOAD_FAILED", "TEST", nil)
	defer c.Close()
	released := false
	defer func() {
		if !released {
			close(releaseHTTP)
		}
	}()
	status, err := c.Handle(context.Background(), "update.retry", nil)
	if err != nil || status.(UpdateStatus).State != "CHECKING" {
		t.Fatal(status, err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("download did not start", u.snapshot())
	}
	c.PrepareShutdown()
	select {
	case <-interrupted:
	case <-time.After(time.Second):
		t.Fatal("HTTP still running")
	}
	if c.ctx.Err() != nil {
		t.Fatal("lost cleanup context")
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
		t.Fatal("reported off with unfinished HTTP")
	case <-time.After(30 * time.Millisecond):
	}
	close(releaseHTTP)
	released = true
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown stuck")
	}
	if len(*launched) != 0 || u.retry(c.updateCtx).State == "CHECKING" {
		t.Fatal("resumed after exit")
	}
}

func TestUpdateStopDuringAuthorizationDoesNotLaunchOrSpendAttemptWithDisplay(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprint(managed), func(t *testing.T) {
			u, launched := managedUpdaterFixture(t)
			c := New(t.Context())
			defer c.Close()
			u.allowed = c.updateAllowed
			u.isClub = func() bool { return false }
			u.managedPolicy = func() (bool, error) { return false, nil }
			checkPersonalUpdate(t, u, launched, 120)
			u.managedPolicy = func() (bool, error) {
				if !managed || claimedOrUnreadable(u.attemptPath(u.ready.Build)) {
					c.PrepareShutdown()
				}
				return managed, nil
			}
			var err error
			if managed {
				u.op.Lock()
				err = u.installManagedLocked()
				u.op.Unlock()
			} else {
				err = u.install(120)
			}
			if !errors.Is(err, context.Canceled) || len(*launched) > 0 || claimedOrUnreadable(u.attemptPath(120)) || u.snapshot().Attempt != "" {
				t.Fatalf("stop ignored: %v launched=%d state=%v", err, len(*launched), u.snapshot())
			}
		})
	}
}

func TestVerifiedUpdateMustMatchVersionInEveryMode(t *testing.T) {
	for _, mode := range []string{"personal", "managed", "silent"} {
		for _, v := range []string{"0.3.886", "0.3.887", "0.3.0889", "0.4.0"} {
			t.Run(mode+"/"+v, func(t *testing.T) {
				pub, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				s := updateVersionFixture(t, 889, v, private, []byte("test-data"), mode == "silent")
				u, launched := newTestUpdater(t, s, pub, "887")
				if mode != "personal" {
					u.managedPolicy = func() (bool, error) { return true, nil }
					u.launchManaged = u.launch
					u.isClub = func() bool { return true }
				}
				if mode == "silent" {
					u.silent = &silentUpdateManager{dir: u.dir, safe: func() bool { return true }}
				}
				u.check(t.Context())
				status := u.snapshot()
				if status.State != "CHECK_FAILED" || status.Error != "UPDATE_BUILD_VERSION_MISMATCH" ||
					u.readyPath != "" || len(*launched) != 0 || claimedOrUnreadable(u.attemptPath(889)) ||
					u.install(889) == nil {
					t.Fatal("mismatch", status.State, status.Error, "stub calls", len(*launched))
				}
			})
		}
	}
}

func TestUpdateVersionOrderAcrossSeries(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct {
		version string
		newer   bool
	}{
		{"0.2.555", false},
		{"0.3.887", false},
		{"0.3.889", true},
		{"0.4.0", true},
	} {
		t.Run(target.version, func(t *testing.T) {
			build, err := release.VersionBuild(target.version)
			if err != nil {
				t.Fatal(err)
			}
			s := updateVersionFixture(t, build, target.version, key, []byte("test"), false)
			u, launched := newTestUpdater(t, s, pub, "887")
			if target.newer {
				checkPersonalUpdate(t, u, launched, build)
				return
			}
			u.check(t.Context())
			if u.snapshot().State != "UP_TO_DATE" || u.readyPath != "" || len(*launched) != 0 || u.install(build) == nil {
				t.Fatal("incorrect update order", target.version)
			}
		})
	}
}
