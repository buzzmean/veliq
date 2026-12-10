package clientservice

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"
)

var uwpProxyPackages = []string{
	"Microsoft.WindowsStore_8wekyb3d8bbwe",
	"Microsoft.StorePurchaseApp_8wekyb3d8bbwe",
	"Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
	"Microsoft.XboxIdentityProvider_8wekyb3d8bbwe",
	"Microsoft.AccountsControl_cw5n1h2txyewy",
}

type loopbackSID struct {
	SID        string `json:"sid"`
	Attributes uint32 `json:"attributes"`
}

// Set receives a fresh merged snapshot, never just VELIQ's package list.
type loopbackBackend interface {
	Lock() (func(), error)
	Installed() (map[string]string, error)
	Read() ([]loopbackSID, error)
	Set([]loopbackSID) error
}

type uwpLoopback struct {
	path      string
	backend   loopbackBackend
	note      func(string)
	installed map[string]string
	checked   time.Time
}

func (u *uwpLoopback) report(code string) {
	if u.note != nil {
		u.note(code)
	}
}

type loopbackLease struct {
	Version int           `json:"version"`
	Owned   []loopbackSID `json:"owned"`
}

func mergeLoopback(current []loopbackSID, installed map[string]string) (merged, added []loopbackSID) {
	merged = slices.Clone(current)
	for _, family := range uwpProxyPackages {
		sid := installed[family]
		if sid == "" || slices.ContainsFunc(merged, func(v loopbackSID) bool { return v.SID == sid }) {
			continue
		}
		entry := loopbackSID{SID: sid}
		merged = append(merged, entry)
		added = append(added, entry)
	}
	return
}

func rollbackLoopback(current, owned []loopbackSID) []loopbackSID {
	result := make([]loopbackSID, 0, len(current))
	for _, v := range current {
		// Preserve an entry whose attributes were changed by another writer.
		if !slices.Contains(owned, v) {
			result = append(result, v)
		}
	}
	return result
}

func (u *uwpLoopback) readLease() (loopbackLease, error) {
	l := loopbackLease{Version: 1}
	st, err := os.Lstat(u.path)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8192 {
		return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
	}
	b, err := os.ReadFile(u.path)
	if err != nil || json.Unmarshal(b, &l) != nil || l.Version != 1 || len(l.Owned) > len(uwpProxyPackages) {
		return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
	}
	for _, v := range l.Owned {
		if !validLoopbackSID(v.SID) {
			return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
		}
	}
	return l, nil
}

func (u *uwpLoopback) save(l loopbackLease) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(u.path), ".uwp-loopback-")
	if err != nil {
		return errors.New("UWP_LOOPBACK_JOURNAL_WRITE_FAILED")
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(name, u.path)
	}
	if err != nil {
		return errors.New("UWP_LOOPBACK_JOURNAL_WRITE_FAILED")
	}
	return nil
}

// NetworkIsolation has no compare-and-swap. Serialize VELIQ processes and
// refuse a detected foreign edit before writing; verify the complete readback.
func (u *uwpLoopback) replace(expected, desired []loopbackSID) error {
	current, err := u.backend.Read()
	if err != nil {
		return err
	}
	if !sameLoopback(current, expected) {
		return errors.New("UWP_LOOPBACK_CONCURRENT_CHANGE")
	}
	if err = u.backend.Set(desired); err != nil {
		return err
	}
	current, err = u.backend.Read()
	if err != nil {
		return err
	}
	if !sameLoopback(current, desired) {
		return errors.New("UWP_LOOPBACK_READBACK_MISMATCH")
	}
	return nil
}

func sameLoopback(a, b []loopbackSID) bool {
	if len(a) != len(b) {
		return false
	}
	a = slices.Clone(a)
	b = slices.Clone(b)
	less := func(a, b loopbackSID) int {
		if a.SID < b.SID {
			return -1
		}
		if a.SID > b.SID {
			return 1
		}
		if a.Attributes < b.Attributes {
			return -1
		}
		if a.Attributes > b.Attributes {
			return 1
		}
		return 0
	}
	slices.SortFunc(a, less)
	slices.SortFunc(b, less)
	return slices.Equal(a, b)
}

func (u *uwpLoopback) ensure() (err error) {
	if u == nil {
		return nil
	}
	defer func() {
		if err != nil {
			slog.Warn("UWP loopback check failed", "code", "UWP_LOOPBACK_ENSURE_FAILED")
			u.report("UWP_LOOPBACK_ENSURE_FAILED")
		}
	}()
	unlock, err := u.backend.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	l, err := u.readLease()
	if err != nil {
		return err
	}
	if u.installed == nil || time.Since(u.checked) >= time.Minute {
		installed, err := u.backend.Installed()
		if err != nil {
			return err
		}
		u.installed, u.checked = installed, time.Now()
	}
	installed := u.installed
	current, err := u.backend.Read()
	if err != nil {
		return err
	}
	// Drop ownership of entries removed or changed externally.
	previousOwned := slices.Clone(l.Owned)
	l.Owned = slices.DeleteFunc(l.Owned, func(v loopbackSID) bool { return !slices.Contains(current, v) })
	merged, added := mergeLoopback(current, installed)
	if len(added) == 0 {
		if !slices.Equal(previousOwned, l.Owned) {
			if err = u.save(l); err != nil {
				return err
			}
		}
		slog.Debug("UWP loopback verified", "installed", len(installed), "owned", len(l.Owned))
		u.report("UWP_LOOPBACK_VERIFIED")
		return nil
	}
	// Persist only confirmed ownership. If killed between Set and journal commit,
	// the unconfirmed additions are preserved as foreign on the next boot.
	// Never claim an existing SID merely because it appears in the allowlist.
	if err = u.save(l); err != nil {
		return err
	}
	if err = u.replace(current, merged); err != nil {
		return err
	}
	l.Owned = append(l.Owned, added...)
	if err = u.save(l); err != nil {
		// Best effort rollback against a fresh snapshot; preserve foreign additions.
		fresh, readErr := u.backend.Read()
		if readErr == nil {
			_ = u.replace(fresh, rollbackLoopback(fresh, added))
		}
		return err
	}
	slog.Info("UWP loopback applied", "added", len(added), "owned", len(l.Owned))
	u.report("UWP_LOOPBACK_APPLIED")
	return nil
}

func (u *uwpLoopback) release() (err error) {
	if u == nil {
		return nil
	}
	defer func() {
		if err != nil {
			slog.Warn("UWP loopback cleanup failed", "code", "UWP_LOOPBACK_RELEASE_FAILED")
			u.report("UWP_LOOPBACK_RELEASE_FAILED")
		}
	}()
	unlock, err := u.backend.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	l, err := u.readLease()
	if err != nil {
		return err
	}
	if len(l.Owned) != 0 {
		current, err := u.backend.Read()
		if err != nil {
			return err
		}
		desired := rollbackLoopback(current, l.Owned)
		if !sameLoopback(current, desired) {
			if err = u.replace(current, desired); err != nil {
				return err
			}
		}
		slog.Info("UWP loopback released", "removed", len(current)-len(desired))
		u.report("UWP_LOOPBACK_RELEASED")
	}
	if err = os.Remove(u.path); os.IsNotExist(err) {
		return nil
	}
	return err
}

func (c *Controller) authorityLoopback() *uwpLoopback {
	if c.browser.authority.exchange != nil {
		return nil
	} // injected, OS-free test lane
	if c.browser.authority.loopback != nil {
		return c.browser.authority.loopback
	}
	u := newNativeLoopback(filepath.Dir(c.customPath))
	if u != nil {
		u.note = func(code string) {
			if d := c.diagnostics.Load(); d != nil {
				d.note("UWP_LOOPBACK", "OWNER_PROXY", "observed", code, 0, "uwp-loopback")
			}
		}
	}
	c.browser.authority.loopback = u
	return u
}
