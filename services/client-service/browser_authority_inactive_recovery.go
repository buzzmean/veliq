package clientservice

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/buzzmean/veliq/core/profiles"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	wp "github.com/buzzmean/veliq/platform/windows"
)

const ownerCleanupFile = "browser-owner-inactive-cleanup.json"

type ownerCleanup struct {
	Version   int                `json:"version"`
	Owner     string             `json:"owner"`
	Original  wp.OwnerProxyState `json:"original"`
	Confirmed bool               `json:"confirmed"`
}

func inactiveOwnerRecoveryChromeProfile(p profiles.Profile) bool {
	if !nativeBrowserProfile(p) || len(p.Executables) == 0 {
		return false
	}
	for _, exe := range p.Executables {
		if !strings.EqualFold(path.Base(strings.ReplaceAll(exe, `\`, "/")), "chrome.exe") {
			return false
		}
	}
	return true
}

func inactiveOwnerProxyAddress(s wp.OwnerProxyState) string {
	if s.Flags != 1 || s.PAC != "" || s.Bypass != "" {
		return ""
	}
	address := authorityServerAddress(s.Server)
	if address == "" || (s.Server != address && s.Server != authorityFixedState(address).Server) {
		return ""
	}
	return address
}
func (s ownerCleanup) canonical() wp.OwnerProxyState {
	return wp.OwnerProxyState{Flags: s.Original.Flags}
}
func readInactiveOwnerCleanup(directory, owner string) (*ownerCleanup, error) {
	path := filepath.Join(directory, ownerCleanupFile)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return nil, errors.New("OWNER_PROXY_CLEANUP_JOURNAL_INVALID")
	}
	raw, err := os.ReadFile(path)
	var j ownerCleanup
	if err != nil || json.Unmarshal(raw, &j) != nil || j.Version != 1 || j.Owner != owner || inactiveOwnerProxyAddress(j.Original) == "" {
		return nil, errors.New("OWNER_PROXY_CLEANUP_JOURNAL_INVALID")
	}
	return &j, nil
}
func writeInactiveOwnerCleanup(directory string, j ownerCleanup) error {
	path := filepath.Join(directory, ownerCleanupFile)
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(directory, ".owner-inactive-cleanup-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Pending entries authorize compensation only. Both states here remain DIRECT.
// New builds refuse stock acquisition for the complete reconciliation turn.
// An older build ignores the sidecar; any normal acquisition must still persist
// a standard v1 lease before it can enable its proxy.
func reconcileInactiveOwnerCleanup(ctx context.Context, directory, owner string, exchange ownerProxyExchange) (bool, error) {
	j, err := readInactiveOwnerCleanup(directory, owner)
	if err != nil {
		return true, err
	}
	if j == nil || j.Confirmed {
		return false, nil
	}
	// Never compensate over a normal lease or an ambiguously changed state.
	active, err := readOwnerProxyLease(filepath.Join(directory, "browser-owner-proxy.json"), owner)
	if err != nil {
		return true, err
	}
	if active != nil {
		return true, errors.New("OWNER_PROXY_CLEANUP_EXISTING_LEASE_PRESERVED")
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return true, errors.New("OWNER_PROXY_CLEANUP_RETURN_UNVERIFIED")
	}
	canonical := j.canonical()
	if current == canonical {
		current, err = exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &canonical, Desired: &j.Original})
		if err != nil || current != j.Original {
			return true, errors.New("OWNER_PROXY_CLEANUP_RETURN_UNVERIFIED")
		}
	} else if current != j.Original {
		return true, errOwnerProxyForeign
	}
	if err = os.Remove(filepath.Join(directory, ownerCleanupFile)); err != nil {
		return true, errors.New("OWNER_PROXY_CLEANUP_JOURNAL_REMOVE_FAILED")
	}
	return true, nil
}

// Only a valid pending record without a stock lease can suppress default
// acquisition. Corrupt optional sidecar data never blocks normal v1 recovery.
func maintainInactiveOwnerCleanup(ctx context.Context, directory, owner string, exchange ownerProxyExchange) (bool, error) {
	j, err := readInactiveOwnerCleanup(directory, owner)
	if err != nil || j == nil || j.Confirmed {
		return false, nil
	}
	lease, err := readOwnerProxyLease(filepath.Join(directory, "browser-owner-proxy.json"), owner)
	if err != nil || lease != nil {
		return false, nil
	}
	return reconcileInactiveOwnerCleanup(ctx, directory, owner, exchange)
}

func cleanInactiveOwnerProxy(ctx context.Context, directory, owner, address string, exchange ownerProxyExchange) error {
	pending, err := reconcileInactiveOwnerCleanup(ctx, directory, owner, exchange)
	if err != nil {
		return err
	}
	if pending {
		return errors.New("OWNER_PROXY_PREVIOUS_CLEANUP_RETURNED")
	}
	if historical, err := readInactiveOwnerCleanup(directory, owner); err != nil {
		return err
	} else if historical != nil {
		return errors.New("OWNER_PROXY_CLEANUP_BACKUP_PRESERVED")
	}
	lease, err := readOwnerProxyLease(filepath.Join(directory, "browser-owner-proxy.json"), owner)
	if err != nil {
		return err
	}
	if lease != nil {
		return errors.New("OWNER_PROXY_EXISTING_LEASE_PRESERVED")
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	if address == "" || inactiveOwnerProxyAddress(current) != address {
		return errOwnerProxyForeign
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	j := ownerCleanup{Version: 1, Owner: owner, Original: current}
	if err = writeInactiveOwnerCleanup(directory, j); err != nil {
		return err
	}
	canonical := j.canonical()
	actual, writeErr := exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &current, Desired: &canonical})
	if writeErr == nil && actual == canonical {
		j.Confirmed = true
		if err = writeInactiveOwnerCleanup(directory, j); err == nil {
			return nil
		}
		writeErr = err
	} else if writeErr == nil {
		writeErr = errors.New("OWNER_PROXY_CLEANUP_READBACK_MISMATCH")
	}
	// Compensation must still be attempted if the caller cancelled after side effects.
	rollback, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, err = reconcileInactiveOwnerCleanup(rollback, directory, owner, exchange)
	return errors.Join(writeErr, err)
}

func (c *Controller) recoverInactiveNativeOwnerProxy(ctx context.Context) (_ any, err error) {
	if c.customPath == "" || c.BrowserOwnerSID == "" || c.ctx.Err() != nil {
		return nil, errors.New("OWNER_PROXY_EXISTING_NATIVE_PROFILE_REQUIRED")
	}
	// Only explicit owner IPC can enter; this action cannot activate any proxy.
	a := &c.browser.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.publish()
	defer func() {
		if err != nil {
			a.lastError = err.Error()
		}
	}()
	dir := filepath.Dir(c.customPath)
	endpoint, err := readAuthorityEndpoints(dir, c.BrowserOwnerSID)
	if err != nil {
		return nil, err
	}
	if endpoint == nil || a.server == nil || a.server.Address() != endpoint.Primary || !a.server.Snapshot().Listening {
		return nil, errors.New("OWNER_PROXY_OWNED_LISTENER_REQUIRED")
	}
	exchange := a.exchange
	if exchange == nil {
		exchange = exchangeOwnerProxy
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err = cleanInactiveOwnerProxy(bounded, dir, c.BrowserOwnerSID, endpoint.Primary, exchange); err != nil {
		return nil, err
	}
	a.applied = false
	a.lastError = ""
	return map[string]any{"inactive_proxy_cleaned": true, "system_proxy_applied": false, "authority_request_observed": false}, nil
}
