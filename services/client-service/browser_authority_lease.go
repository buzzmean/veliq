package clientservice

import (
	"context"
	"encoding/json"
	"errors"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type ownerProxyExchange func(context.Context, wp.OwnerProxyCommand) (wp.OwnerProxyState, error)

var errOwnerProxyForeign = errors.New("OWNER_PROXY_FOREIGN_PRESERVED")
var errOwnerSessionUnavailable = errors.New("OWNER_PROXY_NO_OWNER_SESSION")

type ownerProxyLease struct {
	Version   int                 `json:"version"`
	Owner     string              `json:"owner"`
	Original  wp.OwnerProxyState  `json:"original"`
	Installed wp.OwnerProxyState  `json:"installed"`
	Previous  *wp.OwnerProxyState `json:"previous,omitempty"`
}

func readOwnerProxyLease(path, owner string) (*ownerProxyLease, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 512*1024 {
		return nil, errors.New("OWNER_PROXY_JOURNAL_UNAVAILABLE")
	}
	raw, err := os.ReadFile(path)
	var lease ownerProxyLease
	if err != nil || json.Unmarshal(raw, &lease) != nil || lease.Version != 1 || lease.Owner != owner || !freeOwnerProxy(lease.Original) || !ownedAuthorityProxy(lease.Installed) {
		return nil, errors.New("OWNER_PROXY_JOURNAL_INVALID")
	}
	if lease.Previous != nil && !ownedAuthorityProxy(*lease.Previous) {
		return nil, errors.New("OWNER_PROXY_JOURNAL_INVALID")
	}
	return &lease, nil
}
func ownedAuthorityProxy(s wp.OwnerProxyState) bool {
	if s.Bypass != "" && s.Bypass != storeDeliveryProxyBypass && s.Bypass != storeDeliveryProxyBypassV2 && s.Bypass != storeDeliveryProxyBypassV1 {
		return false
	}
	if s.Flags == 3 && s.PAC == "" {
		return authorityServerAddress(s.Server) != ""
	}
	if s.Bypass != "" {
		return false
	}
	if !validAuthorityPAC(s.PAC) {
		return false
	}
	if s.Flags == 5 && s.Server == "" {
		return true
	} // Existing journal from the first isolated proof.
	address, err := netip.ParseAddrPort(s.Server)
	return s.Flags == 7 && err == nil && address.Addr() == netip.MustParseAddr("127.0.0.1") && address.Port() != 0
}
func authorityFixedState(address string) wp.OwnerProxyState {
	return wp.OwnerProxyState{Flags: 3, Server: "http=" + address + ";https=" + address, Bypass: storeDeliveryProxyBypass}
}
func authorityServerAddress(server string) string {
	address := server
	if strings.HasPrefix(server, "http=") {
		parts := strings.Split(server, ";")
		if len(parts) != 2 || strings.TrimPrefix(parts[0], "http=") != strings.TrimPrefix(parts[1], "https=") {
			return ""
		}
		address = strings.TrimPrefix(parts[0], "http=")
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Addr() != netip.MustParseAddr("127.0.0.1") || endpoint.Port() == 0 {
		return ""
	}
	return endpoint.String()
}
func freeOwnerProxy(s wp.OwnerProxyState) bool {
	return s.PAC == "" && s.Server == "" && s.Flags&2 == 0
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
func releaseOwnerProxy(ctx context.Context, path, owner string, exchange ownerProxyExchange, loopbacks ...*uwpLoopback) (result error) {
	lease, err := readOwnerProxyLease(path, owner)
	if err != nil {
		return err
	}
	return releaseKnownOwnerProxy(ctx, path, owner, lease, exchange, loopbacks...)
}
func releaseKnownOwnerProxy(ctx context.Context, path, owner string, lease *ownerProxyLease, exchange ownerProxyExchange, loopbacks ...*uwpLoopback) (result error) {
	defer func() {
		if result == nil || errors.Is(result, errOwnerProxyForeign) {
			for _, u := range loopbacks {
				if err := u.release(); err != nil {
					result = err
				}
			}
		}
	}()
	if lease == nil {
		return clearSavedOwnerEndpoint(ctx, filepath.Dir(path), owner, exchange)
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	if current != lease.Original {
		if current != lease.Installed && (lease.Previous == nil || current != *lease.Previous) {
			// Windows can disable our fixed proxy while retaining the same server.
			disabled := lease.Installed
			disabled.Flags &^= 2
			if current != disabled || authorityServerAddress(disabled.Server) == "" {
				return errOwnerProxyForeign
			}
		}
		actual, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &current, Desired: &lease.Original})
		if err != nil {
			return err
		}
		if actual != lease.Original {
			return errors.New("OWNER_PROXY_RESTORE_READBACK_MISMATCH")
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return errors.New("OWNER_PROXY_JOURNAL_REMOVE_FAILED")
	}
	return nil
}

// The endpoints file survives a lost lease. A generic localhost proxy is
// insufficient evidence of ownership: match the installation owner and port.
func clearSavedOwnerEndpoint(ctx context.Context, dir, owner string, exchange ownerProxyExchange) error {
	ep, err := readAuthorityEndpoints(dir, owner)
	if err != nil || ep == nil {
		return err
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	address := authorityServerAddress(current.Server)
	if current.Server != "" && address == "" {
		return nil
	}
	if current.PAC != "" {
		if !validAuthorityPAC(current.PAC) {
			return nil
		}
		pacAddress := authorityAddress(current.PAC)
		if address != "" && address != pacAddress {
			return nil
		}
		address = pacAddress
	}
	if address == "" || (address != ep.Primary && !slices.Contains(ep.Compatibility, address)) {
		return nil
	}
	desired := current
	desired.Flags = (desired.Flags &^ 6) | 1
	desired.Server = ""
	desired.PAC = ""
	actual, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &current, Desired: &desired})
	if err == nil && actual != desired {
		return errors.New("OWNER_PROXY_RESTORE_READBACK_MISMATCH")
	}
	return err
}

// ReleaseUpdateProxy runs in the stopped candidate's executable, before the
// installer replaces it. Unlike startup cleanup it must not defer a missing
// session or silently accept foreign changes and discard the journal.
func ReleaseUpdateProxy(manifestPath string) error {
	m, err := LoadManifest(manifestPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return releaseUpdateLease(ctx, filepath.Join(m.StateDirectory, "browser-owner-proxy.json"), m.OwnerSID, exchangeOwnerProxy, newNativeLoopback(m.StateDirectory))
}

func releaseUpdateLease(ctx context.Context, path, owner string, exchange ownerProxyExchange, loopbacks ...*uwpLoopback) error {
	lease, err := readOwnerProxyLease(path, owner)
	if err != nil || lease == nil {
		return err
	}
	return releaseKnownOwnerProxy(ctx, path, owner, lease, exchange, loopbacks...)
}

func ResetStaleOwnerProxy(m Manifest) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	err := releaseOwnerProxy(ctx, filepath.Join(m.StateDirectory, "browser-owner-proxy.json"), m.OwnerSID, exchangeOwnerProxy, newNativeLoopback(m.StateDirectory))
	// Before interactive logon there is no owner WinINet session. Leave the
	// journal in place for reconciliation when the owner session is available.
	if errors.Is(err, errOwnerProxyForeign) || errors.Is(err, errOwnerSessionUnavailable) {
		return nil
	}
	return err
}
