package clientservice

// A previous version changed WinINET. Only tests can create that legacy
// lease now. Production is limited to compare-and-restore of its old values.
import (
	"context"
	"encoding/json"
	"errors"
	wp "github.com/buzzmean/veliq/platform/windows"
	"os"
	"path/filepath"
)

func authorityFixedState(address string) wp.OwnerProxyState {
	return wp.OwnerProxyState{Flags: 3, Server: "http=" + address + ";https=" + address, Bypass: storeDeliveryProxyBypass}
}
func writeOwnerProxyLease(path string, lease ownerProxyLease) error {
	raw, err := json.Marshal(lease)
	if err != nil {
		return errors.New("OWNER_PROXY_JOURNAL_WRITE_FAILED")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".owner-proxy-")
	if err != nil {
		return errors.New("OWNER_PROXY_JOURNAL_WRITE_FAILED")
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		return errors.New("OWNER_PROXY_JOURNAL_WRITE_FAILED")
	}
	return nil
}

// Persist before mutation, so a process crash at any instruction is recoverable.
// Compare-before-write is not an atomic Windows transaction; foreign changes
// seen before a write or during readback are refused and never blindly restored.
func acquireOwnerProxy(ctx context.Context, path, owner, pac string, exchange ownerProxyExchange) error {
	return acquireOwnerProxyState(ctx, path, owner, wp.OwnerProxyState{Flags: 5, PAC: pac}, exchange)
}
func acquireOwnerProxyState(ctx context.Context, path, owner string, desired wp.OwnerProxyState, exchange ownerProxyExchange, loopbacks ...*uwpLoopback) (result error) {
	defer func() {
		if result == nil || len(loopbacks) == 0 {
			return
		}
		// A failed/foreign/disabled proxy must not retain our exemption lease.
		// An uncertain IPC outcome is reconciled first, never blindly rolled back.
		current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
		if err == nil && (current.Flags&2 == 0 || !ownedAuthorityProxy(current)) {
			for _, u := range loopbacks {
				result = errors.Join(result, u.release())
			}
		}
	}()
	if !ownedAuthorityProxy(desired) {
		return errors.New("OWNER_PROXY_PAC_INVALID")
	}
	lease, err := readOwnerProxyLease(path, owner)
	if err != nil {
		return err
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	if lease == nil {
		if !freeOwnerProxy(current) {
			return errOwnerProxyForeign
		}
		lease = &ownerProxyLease{Version: 1, Owner: owner, Original: current}
	} else if current != lease.Installed && current != lease.Original && (lease.Previous == nil || current != *lease.Previous) {
		return errOwnerProxyForeign
	}
	if desired.Flags&2 != 0 && authorityServerAddress(desired.Server) != "" {
		for _, u := range loopbacks {
			if err := u.ensure(); err != nil {
				return err
			}
		}
	}
	// Previous authorizes recovery only while the result of a change is
	// uncertain. Once confirmed, an external return to that endpoint must
	// be treated as a foreign edit. Keep the original restoration target.
	settle := func() error {
		if lease.Previous == nil {
			return nil
		}
		lease.Installed = desired
		lease.Previous = nil
		return writeOwnerProxyLease(path, *lease)
	}
	if current == desired {
		return settle()
	}
	lease.Installed = desired
	lease.Previous = nil
	if current != lease.Original {
		previous := current
		lease.Previous = &previous
	}
	if err := writeOwnerProxyLease(path, *lease); err != nil {
		return err
	}
	actual, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &current, Desired: &desired})
	if err != nil {
		return err
	}
	if actual != desired {
		return errors.New("OWNER_PROXY_READBACK_MISMATCH")
	}
	return settle()
}
