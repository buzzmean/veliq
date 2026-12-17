package clientservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/buzzmean/veliq/core/security"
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
	if err != nil || security.Parse(b, &l) != nil || l.Version != 1 || len(l.Owned) > len(uwpProxyPackages) {
		return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
	}
	// Legacy save used json.Marshal. Reject a missing version, absent
	// attributes and duplicate fields instead of inheriting Go defaults.
	canonical, err := json.Marshal(l)
	if err != nil || !bytes.Equal(b, canonical) {
		return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
	}
	for i, v := range l.Owned {
		if !validLoopbackSID(v.SID) || v.Attributes != 0 || slices.Contains(l.Owned[:i], v) {
			return l, errors.New("UWP_LOOPBACK_JOURNAL_INVALID")
		}
	}
	return l, nil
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
	// On a clean install there is no UWP work, even if the native API is
	// unavailable. Do not query installed applications or touch their ACLs.
	if _, e := os.Lstat(u.path); os.IsNotExist(e) {
		return nil
	}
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
			installed, e := u.backend.Installed()
			if e != nil {
				return e
			}
			for _, entry := range l.Owned {
				if !slices.Contains(current, entry) {
					continue
				}
				matches := 0
				for _, family := range uwpProxyPackages {
					if installed[family] == entry.SID {
						matches++
					}
				}
				count := 0
				for _, live := range current {
					if live.SID == entry.SID {
						count++
					}
				}
				if matches != 1 || count != 1 {
					return errors.New("UWP_LOOPBACK_OWNERSHIP_UNCONFIRMED")
				}
			}
			if err = u.sameLease(l); err != nil {
				return err
			}
			if err = u.replace(current, desired); err != nil {
				return err
			}
		}
		slog.Info("UWP loopback released", "removed", len(current)-len(desired))
		u.report("UWP_LOOPBACK_RELEASED")
	}
	if err = u.sameLease(l); err != nil {
		return err
	}
	if err = os.Remove(u.path); os.IsNotExist(err) {
		return nil
	}
	return err
}

func (u *uwpLoopback) sameLease(want loopbackLease) error {
	current, err := u.readLease()
	if err != nil {
		return err
	}
	if current.Version != want.Version || !slices.Equal(current.Owned, want.Owned) {
		return errors.New("UWP_LOOPBACK_JOURNAL_CHANGED")
	}
	return nil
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
