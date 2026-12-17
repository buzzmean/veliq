package clientservice

import (
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/mod/semver"

	"github.com/buzzmean/veliq/core/release"
	"github.com/buzzmean/veliq/core/security"
)

// BuildSequence — совместимый числовой номер обновления из VERSION (-ldflags -X).
// "0" (developer build) never auto-updates.
var BuildSequence = "0"

// ReleaseVersion задаётся сборкой строго из корневого VERSION.
var ReleaseVersion string

func currentReleaseVersion() string {
	if ReleaseVersion != "" {
		return ReleaseVersion
	}
	return "0.3." + BuildSequence
}

const updateRepository = "buzzmean/veliq"
const updateInterval = 6 * time.Hour

type UpdateStatus struct {
	// Public correlation only. Never used as permission to install or retry.
	Attempt     string    `json:"attempt,omitempty"`
	PolicyKnown bool      `json:"policy_known,omitempty"`
	Managed     bool      `json:"managed_auto_install,omitempty"`
	Downloaded  int64     `json:"downloaded_bytes,omitempty"`
	Total       int64     `json:"total_bytes,omitempty"`
	State       string    `json:"state"`
	Current     string    `json:"current_build"`
	Available   uint64    `json:"available_build,omitempty"`
	Version     string    `json:"available_version,omitempty"`
	Error       string    `json:"error,omitempty"`
	Via         string    `json:"via,omitempty"`
	Checked     time.Time `json:"checked_at,omitempty"`
}

type updater struct {
	silent        *silentUpdateManager
	op            sync.Mutex // Serializes checks and owner-authorized installation.
	ready         release.Manifest
	readyPath     string
	mu            sync.Mutex
	status        UpdateStatus
	http          *http.Client
	relay         *http.Client // optional: same requests through the VELIQ relay
	viaRelay      bool
	keys          map[string]ed25519.PublicKey
	dir           string // service install directory, e.g. %ProgramData%\VELIQ
	api           string
	launch        func(path string) error
	launchManaged func(path string) error
	current       uint64
	isClub        func() bool
	managedPolicy func() (bool, error)
	allowed       func() bool
}

func newUpdater(keys map[string]ed25519.PublicKey, dir string, launch func(string) error) *updater {
	current, _ := strconv.ParseUint(BuildSequence, 10, 64)
	return &updater{status: UpdateStatus{State: "IDLE", Current: BuildSequence}, http: &http.Client{Timeout: 30 * time.Minute}, keys: keys, dir: dir, api: "https://api.github.com/repos/" + updateRepository + "/releases/latest", launch: launch, current: current, managedPolicy: readManagedUpdatePolicy}
}

func (u *updater) snapshot() UpdateStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

func (u *updater) set(state, failure string, m *release.Manifest) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status.Attempt = ""
	if state == "INSTALLING" {
		var id [16]byte
		cryptorand.Read(id[:])
		u.status.Attempt = hex.EncodeToString(id[:])
	}
	u.status.State, u.status.Error, u.status.Checked = state, failure, time.Now()
	u.status.Via = "direct"
	if u.viaRelay {
		u.status.Via = "relay"
	}
	if m != nil {
		u.status.Available, u.status.Version = m.Build, m.Version
	}
}

func (u *updater) clubInstallation() bool {
	if u.isClub != nil && u.isClub() {
		return true
	}
	_, err := os.Stat(filepath.Join(u.dir, "club-mode.json"))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

// Club updates require an explicit machine administrator policy. A guest IPC
// call, club marker alone or a cached package never grants this permission.
func (u *updater) updateMode() (managed bool, disabled string) {
	if u.current == 0 {
		return false, "DEVELOPER_BUILD"
	}
	allowed, err := u.managedPolicy()
	if err != nil {
		return false, "UPDATE_POLICY_UNTRUSTED"
	}
	if allowed {
		// This administrator policy marks a managed club PC independently of
		// how it was activated. Ordinary code activation need not use ClubImage.
		return true, ""
	}
	if u.clubInstallation() {
		return false, "CLUB_IMAGE_MANAGED"
	}
	return false, ""
}

func (c *Controller) updateAllowed() bool {
	return c.updateCtx.Err() == nil && c.activationNetworkAllowed()
}

func (u *updater) stopped() bool {
	return u.allowed != nil && !u.allowed()
}

func (u *updater) run(ctx context.Context) {
	// Stagger club boot storms; no new network worker or recurring process.
	delay := time.Minute + time.Duration(rand.IntN(30000))*time.Millisecond
	if u.silent != nil {
		delay = silentInterval()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		u.check(ctx)
		// A throttled or stalled download resumes soon from the partial file
		// instead of waiting for the next regular check.
		if s := u.snapshot(); s.State == "DOWNLOAD_FAILED" && s.Error == "UPDATE_DOWNLOAD_SLOW" {
			timer.Reset(10 * time.Second)
		} else if s.State == "DOWNLOAD_FAILED" || s.State == "CHECK_FAILED" {
			timer.Reset(downloadRetry)
		} else {
			if u.silent != nil {
				if s.State == "WAITING_SAFE_WINDOW" || s.State == "INSTALLING" {
					timer.Reset(15 * time.Second)
				} else {
					timer.Reset(silentInterval())
				}
			} else {
				timer.Reset(updateInterval)
			}
		}
	}
}

const downloadRetry = 3 * time.Minute

// Abort a download that delivers nothing for this long; it resumes later.
const downloadStall = time.Minute

// A direct download slower than downloadSlowBytes per downloadSlowWindow switches to the relay.
const downloadSlowWindow = 30 * time.Second
const downloadSlowBytes = 3 << 20

type githubRelease struct {
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func (u *updater) check(ctx context.Context) {
	if !u.op.TryLock() {
		return
	}
	defer u.op.Unlock()
	u.checkLocked(ctx, u.snapshot())
}

// Publish the retry synchronously. A caller must not get the old failure back
// while an accepted check is already running. A retry never replays Setup.
func (u *updater) retry(ctx context.Context) UpdateStatus {
	if !u.op.TryLock() {
		return u.displayStatus()
	}
	previous := u.snapshot()
	if ctx.Err() != nil || u.stopped() || (previous.State != "DOWNLOAD_FAILED" && previous.State != "CHECK_FAILED") {
		u.op.Unlock()
		return u.displayStatus()
	}
	u.set("CHECKING", "", nil)
	accepted := u.displayStatus()
	go func() {
		defer u.op.Unlock()
		u.checkLocked(ctx, previous)
	}()
	return accepted
}

func (u *updater) checkLocked(ctx context.Context, previous UpdateStatus) {
	if ctx.Err() != nil || u.stopped() || previous.State == "INSTALLING" {
		return
	}
	managed, reason := u.updateMode()
	u.mu.Lock()
	u.status.Managed = managed
	u.mu.Unlock()
	if reason != "" {
		u.set("DISABLED", reason, nil)
		return
	}
	if u.silent != nil {
		if !managed {
			u.set("DISABLED", "UPDATE_POLICY_REQUIRED", nil)
			return
		}
		if u.snapshot().State == "WAITING_SAFE_WINDOW" && u.readyPath != "" && u.silent.recentCheck() {
			u.set("READY", "", &u.ready)
			if ctx.Err() == nil {
				_ = u.installManagedLocked()
			}
			return
		}
		u.silent.checked()
	}
	// Only a pending download retry inherits the previous choice. A temporary
	// outage must not pin all later release checks to the relay.
	if previous.State != "DOWNLOAD_FAILED" {
		u.preferRelay(false)
	}
	m, setupURL, e := u.latest(ctx)
	if e != nil {
		u.set("CHECK_FAILED", e.Error(), nil)
		return
	}
	expectedBuild, versionErr := release.VersionBuild(m.Version)
	if !semver.IsValid("v"+m.Version) || versionErr != nil || m.Build != expectedBuild {
		u.set("CHECK_FAILED", "UPDATE_BUILD_VERSION_MISMATCH", &m)
		return
	}
	if m.Build <= u.current || semver.Compare("v"+m.Version, "v"+currentReleaseVersion()) <= 0 {
		u.set("UP_TO_DATE", "", &m)
		return
	}
	if u.silent != nil {
		attempt := u.attemptPath(m.Build)
		rollback := filepath.Join(u.dir, "updates", fmt.Sprintf("rollback-%d.reason", m.Build))
		if claimedOrUnreadable(attempt) || claimedOrUnreadable(rollback) {
			u.set("INSTALL_FAILED", "UPDATE_AUTO_ATTEMPT_RECORDED", &m)
			return
		}
	}
	u.readyPath = ""
	u.progress(0, m.SetupSize)
	u.set("DOWNLOADING", "", &m)
	path, e := u.download(ctx, setupURL, m, managed)
	if e != nil {
		// Report the path that failed before choosing one for the next attempt.
		u.set("DOWNLOAD_FAILED", e.Error(), &m)
		u.preferRelay(!u.usingRelay())
		return
	}
	u.ready, u.readyPath = m, path
	u.progress(m.SetupSize, m.SetupSize)
	u.set("READY", "", &m)
	if managed && ctx.Err() == nil && !u.stopped() {
		_ = u.installManagedLocked()
	}
}

// Personal installations require an authenticated owner action. Managed clubs
// instead use the separate machine administrator policy, never guest IPC.
func (u *updater) install(build uint64) error {
	if !u.op.TryLock() {
		return errors.New("UPDATE_BUSY")
	}
	defer u.op.Unlock()
	// Even when the administrator enables background installation, club users
	// cannot trigger SYSTEM Setup through the personal owner IPC path.
	if u.silent != nil {
		return errors.New("CLUB_ADMIN_MANAGED")
	}
	if u.clubInstallation() {
		return errors.New("CLUB_IMAGE_MANAGED")
	}
	managed, reason := u.updateMode()
	if managed {
		return errors.New("CLUB_ADMIN_MANAGED")
	}
	if reason != "" {
		u.set("DISABLED", reason, nil)
		return errors.New(reason)
	}
	state := u.snapshot().State
	if (state != "READY" && state != "INSTALL_FAILED") || u.readyPath == "" || build != u.ready.Build || build <= u.current {
		return errors.New("UPDATE_NOT_READY")
	}
	return u.launchReadyLocked(nil)
}

func (u *updater) launchReadyLocked(attempt os.FileInfo) error {
	managed := attempt != nil
	// Recheck the verified manifest's size/hash immediately before launch.
	if ok, _ := fileMatches(u.readyPath, u.ready); !ok {
		if managed && u.silent != nil {
			if err := os.Remove(u.readyPath); err == nil || errors.Is(err, os.ErrNotExist) {
				_ = os.Remove(u.attemptPath(u.ready.Build))
			}
		}
		u.readyPath = ""
		u.set("DOWNLOAD_FAILED", "UPDATE_DOWNLOAD_MISMATCH", &u.ready)
		return errors.New("UPDATE_DOWNLOAD_MISMATCH")
	}
	launch := u.launch
	if managed {
		launch = u.launchManaged
	}
	if launch == nil {
		u.set("INSTALL_FAILED", "UPDATE_LAUNCH_FAILED", &u.ready)
		return errors.New("UPDATE_LAUNCH_FAILED")
	}
	// Stop may have been requested while policy or the file hash was
	// being checked. Only release the exact claim created by this call.
	if u.stopped() {
		if managed {
			path := u.attemptPath(u.ready.Build)
			current, err := os.Lstat(path)
			if err == nil && (!current.Mode().IsRegular() || !os.SameFile(attempt, current) || current.Size() != attempt.Size()) {
				return errors.New("UPDATE_AUTO_ATTEMPT_UNAVAILABLE")
			}
			if err == nil {
				err = os.Remove(path)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return errors.New("UPDATE_AUTO_ATTEMPT_UNAVAILABLE")
			}
		}
		return context.Canceled
	}
	u.set("INSTALLING", "", &u.ready)
	if err := launch(u.readyPath); err != nil {
		u.set("INSTALL_FAILED", "UPDATE_LAUNCH_FAILED", &u.ready)
		return errors.New("UPDATE_LAUNCH_FAILED")
	}
	return nil
}

// A successful replacement stops this old service. If it is still alive when
// Setup exits, expose a retryable failure instead of leaving INSTALLING forever.
func (u *updater) installExited() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.status.State == "INSTALLING" {
		u.status.State, u.status.Error, u.status.Attempt = "INSTALL_FAILED", "UPDATE_NOT_COMPLETED", ""
	}
}

func (u *updater) progress(have, total int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if have > total {
		have = total
	}
	u.status.Downloaded, u.status.Total = have, total
}

// A metadata request has its own short deadline, separate from the large
// installer download. Only temporary delivery failures justify one retry.
func readUpdateMetadata(req *http.Request, client *http.Client, limit int64) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	resp, err := client.Do(req.Clone(ctx))
	if err != nil {
		var invalidCert *tls.CertificateVerificationError
		return nil, !errors.As(err, &invalidCert), errors.New("UPDATE_SOURCE_UNREACHABLE")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retry := false
		switch resp.StatusCode {
		case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
			http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			retry = true
		}
		return nil, retry, fmt.Errorf("UPDATE_SOURCE_HTTP_%d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, true, errors.New("UPDATE_SOURCE_UNREACHABLE")
	}
	return data, false, nil
}

func (u *updater) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "VELIQ-updater")
	data, retry, err := readUpdateMetadata(req, u.client(), limit)
	if retry && u.relay != nil && ctx.Err() == nil {
		u.preferRelay(!u.usingRelay())
		data, _, err = readUpdateMetadata(req, u.client(), limit)
	}
	return data, err
}

func (u *updater) latest(ctx context.Context) (release.Manifest, string, error) {
	var m release.Manifest
	body, e := u.get(ctx, u.api, 1<<20)
	if e != nil {
		return m, "", e
	}
	var r githubRelease
	if json.Unmarshal(body, &r) != nil {
		return m, "", errors.New("UPDATE_RELEASE_INVALID")
	}
	manifestURL, setupURL := "", ""
	asset, domain := release.ManifestAsset, release.Domain
	if u.silent != nil {
		asset, domain = release.SilentManifestAsset, release.SilentDomain
	}
	for _, a := range r.Assets {
		switch a.Name {
		case asset:
			manifestURL = a.URL
		case release.SetupAsset:
			setupURL = a.URL
		}
	}
	if manifestURL == "" || setupURL == "" {
		return m, "", errors.New("UPDATE_ASSETS_MISSING")
	}
	signed, e := u.get(ctx, manifestURL, security.MaxDocument)
	if e != nil {
		return m, "", e
	}
	if security.Verify(domain, u.keys, signed, &m) != nil || m.Validate() != nil {
		return m, "", errors.New("UPDATE_SIGNATURE_INVALID")
	}
	return m, setupURL, nil
}

func (u *updater) download(ctx context.Context, url string, m release.Manifest, managed bool) (string, error) {
	dir := filepath.Join(u.dir, "updates")
	if u.silent != nil {
		dir = filepath.Join(dir, "staging")
	}
	if e := os.MkdirAll(dir, 0o700); e != nil {
		return "", e
	}
	path := filepath.Join(dir, fmt.Sprintf("VELIQ-Setup-%d.exe", m.Build))
	if u.silent != nil {
		if err := pruneStaging(dir, filepath.Base(path)); err != nil {
			return "", err
		}
	}
	if ok, _ := fileMatches(path, m); ok {
		return path, nil
	}
	if u.silent != nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	// Resume a partial download: hash what is already on disk, request the rest.
	tmp := path + ".part"
	h := sha256.New()
	have := int64(0)
	if info, err := os.Lstat(tmp); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
		f, err := os.Open(tmp)
		if err != nil {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
		have, err = io.Copy(h, io.LimitReader(f, m.SetupSize+1))
		if closeErr := f.Close(); err != nil || closeErr != nil {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
	}
	// A crash can leave all bytes on disk just before the final rename.
	// Range: bytes=<size>- would return 416 on every subsequent check.
	if have == m.SetupSize && hex.EncodeToString(h.Sum(nil)) == m.SetupSHA256 {
		if err := os.Rename(tmp, path); err != nil {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
		return path, nil
	}
	if have >= m.SetupSize {
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
		h.Reset()
		have = 0
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	req, e := http.NewRequestWithContext(work, http.MethodGet, url, nil)
	if e != nil {
		return "", e
	}
	req.Header.Set("User-Agent", "VELIQ-updater")
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, e := u.client().Do(req)
	if e == nil && have > 0 && resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		// Some origins reject even a valid resume offset. Keep the partial
		// file until the same source accepts a single full request.
		resp.Body.Close()
		if work.Err() != nil {
			return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
		}
		req = req.Clone(work)
		req.Header.Del("Range")
		resp, e = u.client().Do(req)
	}
	if e != nil {
		return "", errors.New("UPDATE_SOURCE_UNREACHABLE")
	}
	defer resp.Body.Close()
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	switch {
	case resp.StatusCode == http.StatusPartialContent && req.Header.Get("Range") != "":
	case resp.StatusCode == http.StatusOK:
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		h.Reset()
		have = 0
	default:
		return "", fmt.Errorf("UPDATE_SOURCE_HTTP_%d", resp.StatusCode)
	}
	f, e := os.OpenFile(tmp, flags, 0o600)
	if e != nil {
		return "", e
	}
	// Abort when nothing arrives for downloadStall; the next attempt resumes.
	stall := time.AfterFunc(downloadStall, cancel)
	defer stall.Stop()
	var got atomic.Int64
	body := &progressReader{r: io.LimitReader(resp.Body, m.SetupSize-have+1), onRead: func(n int) { got.Add(int64(n)); u.progress(have+got.Load(), m.SetupSize); stall.Reset(downloadStall) }}
	slow := atomic.Bool{}
	if !u.usingRelay() && u.relay != nil {
		// Throttled direct path (seen at ~20 KB/s): give up early and resume via relay.
		go func() {
			tick := time.NewTicker(downloadSlowWindow)
			defer tick.Stop()
			last := int64(0)
			for {
				select {
				case <-work.Done():
					return
				case <-tick.C:
					now := got.Load()
					if now-last < downloadSlowBytes {
						slow.Store(true)
						cancel()
						return
					}
					last = now
				}
			}
		}()
	}
	var reader io.Reader = body
	if managed {
		reader = &pacedUpdateReader{ctx: work, reader: body, started: time.Now()}
	}
	n, e := io.Copy(io.MultiWriter(f, h), reader)
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		if slow.Load() {
			return "", errors.New("UPDATE_DOWNLOAD_SLOW")
		}
		return "", errors.New("UPDATE_DOWNLOAD_INTERRUPTED")
	}
	if have+n != m.SetupSize || hex.EncodeToString(h.Sum(nil)) != m.SetupSHA256 {
		os.Remove(tmp)
		return "", errors.New("UPDATE_DOWNLOAD_MISMATCH")
	}
	if e = os.Rename(tmp, path); e != nil {
		return "", e
	}
	return path, nil
}

type progressReader struct {
	r      io.Reader
	onRead func(int)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, e := p.r.Read(b)
	if n > 0 {
		p.onRead(n)
	}
	return n, e
}

func fileMatches(path string, m release.Manifest) (bool, error) {
	f, e := os.Open(path)
	if e != nil {
		return false, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, f)
	return e == nil && n == m.SetupSize && hex.EncodeToString(h.Sum(nil)) == m.SetupSHA256, e
}

func (u *updater) preferRelay(use bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.viaRelay = use && u.relay != nil
}

func (u *updater) usingRelay() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.viaRelay && u.relay != nil
}

func (u *updater) client() *http.Client {
	if u.usingRelay() {
		return u.relay
	}
	return u.http
}
