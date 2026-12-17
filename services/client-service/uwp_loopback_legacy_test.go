package clientservice

// Regression fixtures only. Shipped VELIQ no longer adds loopback exclusions.
import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"
)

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
