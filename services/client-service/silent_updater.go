package clientservice

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type silentUpdateStatus struct {
	Enabled        bool      `json:"enabled"`
	State          string    `json:"state"`
	CurrentVersion string    `json:"current_version"`
	PendingVersion string    `json:"pending_version"`
	LastCheck      time.Time `json:"last_check"`
	LastError      string    `json:"last_error"`
	RollbackCount  int       `json:"rollback_count"`
}

type silentUpdateManager struct {
	dir               string
	safe              func() bool
	mu                sync.Mutex
	lastCheck, readAt time.Time
	rollbackBuild     uint64
	rollbackCount     int
	rollbackReason    string
}

func (c *Controller) configureSilentUpdater(u *updater, m Manifest) {
	if !m.SilentAutoUpdaterV1 {
		return
	}
	u.silent = c.silentHistory
	if u.silent == nil {
		u.silent = &silentUpdateManager{dir: u.dir, safe: c.silentWindow}
	}
	if m.SilentUpdateReleaseURL != "" {
		u.api = m.SilentUpdateReleaseURL
	}
	u.launchManaged = func(path string) error { return launchSilentSetup(path, u.snapshot().Attempt, u.silentExited) }
}

// Read machine permission before the first delayed check. No network or
// launch here. The check and the installer both revalidate permission.
func (u *updater) initialSilentStatus() UpdateStatus {
	return u.withPolicy(UpdateStatus{State: "IDLE", Current: u.snapshot().Current})
}

// Read permission for display without scheduling a check or mutating an active download.
func (u *updater) displayStatus() UpdateStatus {
	v := u.snapshot()
	if u.silent == nil {
		return v
	}
	return u.withPolicy(v)
}

func (u *updater) withPolicy(v UpdateStatus) UpdateStatus {
	managed, reason := u.updateMode()
	v.Managed = managed
	v.PolicyKnown = reason == "" || reason == "CLUB_IMAGE_MANAGED"
	if v.State == "INSTALLING" {
		return v
	}
	if !managed {
		if reason == "" {
			reason = "UPDATE_POLICY_REQUIRED"
		}
		v.State, v.Error = "DISABLED", reason
		v.Version, v.Available = "", 0
	} else if v.State == "DISABLED" {
		v.State, v.Error = "IDLE", ""
	}
	return v
}

func silentInterval() time.Duration { return time.Hour + rand.N(time.Hour) }
func (s *silentUpdateManager) checked() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCheck = time.Now().UTC()
}
func (s *silentUpdateManager) recentCheck() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.lastCheck) < time.Hour
}

func claimedOrUnreadable(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}

var stagedName = regexp.MustCompile(`^VELIQ-Setup-[0-9]+\.exe(\.part)?$`)

func pruneStaging(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.Type().IsRegular() && stagedName.MatchString(name) && name != keep && name != keep+".part" {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Отменённая до первого изменения транзакция освобождает попытку для следующего окна.
func (u *updater) silentExited() {
	u.op.Lock()
	defer u.op.Unlock()
	if u.snapshot().State != "INSTALLING" {
		return
	}
	if _, err := os.Stat(u.attemptPath(u.ready.Build)); errors.Is(err, os.ErrNotExist) {
		u.set("WAITING_SAFE_WINDOW", "", &u.ready)
		return
	}
	u.installExited()
}

func (c *Controller) silentWindow() bool { return c.windowClear(idleWindowsSessions) }

func (c *Controller) windowClear(sessionIdle func() bool) bool {
	if c.Engine == nil || time.Since(time.Unix(0, c.lastSilentGame.Load())) < 15*time.Second {
		return false
	}
	if q := c.Engine.GameQoS; q != nil && q.Status().Active {
		return false
	}
	if c.antiCheat != nil {
		a := c.antiCheat.view.Load()
		if a == nil || a.Suspended || a.Unloaded {
			return false
		}
	}
	for _, f := range c.Engine.Snapshot() {
		if f.Protocol == "udp" && time.Since(f.LastActivity) < 15*time.Second {
			return false
		}
	}
	// Прямые звонки и игры могут проходить мимо перехвата. В сомнительном
	// случае откладываем установку, в том числе для отключённых сеансов RDP.
	return sessionIdle()
}

var rollbackFile = regexp.MustCompile(`^rollback-([1-9][0-9]*)\.reason$`)
var errorCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{3,80}$`)

func (s *silentUpdateManager) readRollbacks(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	count := 0
	var latest uint64
	var reason string
	for _, e := range entries {
		m := rollbackFile.FindStringSubmatch(e.Name())
		if !e.Type().IsRegular() || m == nil {
			continue
		}
		build, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			continue
		}
		count++
		if build > latest {
			latest = build
			reason = "UPDATE_TRANSACTION_ROLLED_BACK"
			if info, err := e.Info(); err == nil && info.Size() <= 96 {
				if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil && errorCode.MatchString(strings.TrimSpace(string(b))) {
					reason = strings.TrimSpace(string(b))
				}
			}
		}
	}
	s.rollbackCount, s.rollbackBuild, s.rollbackReason = count, latest, reason
}

func (u *updater) silentStatus() silentUpdateStatus {
	return u.silent.status(u.displayStatus())
}

func (s *silentUpdateManager) status(v UpdateStatus) silentUpdateStatus {
	current, _ := strconv.ParseUint(v.Current, 10, 64)
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.readAt) > 5*time.Second {
		s.readRollbacks(filepath.Join(s.dir, "updates"))
		s.readAt = time.Now()
	}
	out := silentUpdateStatus{Enabled: v.Managed, State: "idle", CurrentVersion: "0.3." + v.Current, LastCheck: s.lastCheck, LastError: v.Error, RollbackCount: s.rollbackCount}
	if ReleaseVersion != "" {
		out.CurrentVersion = ReleaseVersion
	}
	if v.Available > current {
		out.PendingVersion = v.Version
	}
	switch v.State {
	case "DISABLED":
		out.Enabled = false
		out.State = "disabled"
	case "DOWNLOADING":
		out.State = "downloading"
	case "READY":
		out.State = "ready_to_apply"
	case "WAITING_SAFE_WINDOW":
		out.State = "waiting_safe_window"
	case "INSTALLING":
		out.State = "applying"
	default:
		switch v.State {
		case "CHECK_FAILED", "DOWNLOAD_FAILED", "INSTALL_FAILED":
			if v.Error != "UPDATE_AUTO_ATTEMPT_RECORDED" {
				out.State = "failed"
			}
		case "IDLE", "NOT_STARTED":
			if v.Checked.IsZero() {
				out.State = "pending_check"
			}
		}
		if s.rollbackBuild > current && s.rollbackBuild >= v.Available {
			out.State = "rolled_back"
			out.PendingVersion = fmt.Sprintf("0.3.%d", s.rollbackBuild)
			if v.Error == "" || v.Error == "UPDATE_AUTO_ATTEMPT_RECORDED" || v.Error == "UPDATE_NOT_COMPLETED" {
				out.LastError = s.rollbackReason
			}
		}
	}
	return out
}
