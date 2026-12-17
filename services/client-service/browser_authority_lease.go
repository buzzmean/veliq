package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/security"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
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
	if err != nil || security.Parse(raw, &lease) != nil {
		return nil, errors.New("OWNER_PROXY_JOURNAL_INVALID")
	}
	if owner == "" || lease.Owner != owner {
		return nil, recoveryOwner
	}
	if lease.Version != 1 || !freeOwnerProxy(lease.Original) || !ownedAuthorityProxy(lease.Installed) {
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
	return s.Flags == 7 && authorityAddress(s.PAC) == s.Server && err == nil && address.Addr() == netip.MustParseAddr("127.0.0.1") && address.Port() != 0
}
func authorityServerAddress(server string) string {
	address := server
	if strings.HasPrefix(server, "http=") {
		parts := strings.Split(server, ";")
		if len(parts) != 2 || !strings.HasPrefix(parts[1], "https=") || strings.TrimPrefix(parts[0], "http=") != strings.TrimPrefix(parts[1], "https=") {
			return ""
		}
		address = strings.TrimPrefix(parts[0], "http=")
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Addr() != netip.MustParseAddr("127.0.0.1") || endpoint.Port() == 0 {
		return ""
	}
	if address != endpoint.String() {
		return ""
	}
	return endpoint.String()
}
func freeOwnerProxy(s wp.OwnerProxyState) bool {
	return s.PAC == "" && s.Server == "" && s.Flags & ^uint32(9) == 0
}

// The only WinINET write in the production service is a conditional
// restoration of a verified pre-existing lease. The owner worker applies
// exactly the same boundary, independently of the caller.
func ValidLegacyRestore(expected, original wp.OwnerProxyState) bool {
	return ownedAuthorityProxy(expected) && freeOwnerProxy(original)
}

func releaseOwnerProxy(ctx context.Context, path, owner string, exchange ownerProxyExchange, loopbacks ...*uwpLoopback) (result error) {
	// The UWP journal is independent of the interactive user's WinINET state.
	// In particular a missing owner session must not hide a second error.
	defer func() {
		for _, u := range loopbacks {
			if err := u.release(); err != nil {
				result = errors.Join(result, recoveryError(recoveryUWP, err))
			}
		}
	}()
	lease, err := readOwnerProxyLease(path, owner)
	if err != nil {
		return err
	}
	if lease == nil {
		return checkLegacyEndpoint(ctx, filepath.Dir(path), owner, exchange)
	}
	return restoreOwnerLease(ctx, path, owner, lease, exchange)
}

func leaseMatches(path, owner string, expected *ownerProxyLease) error {
	actual, err := readOwnerProxyLease(path, owner)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("OWNER_PROXY_JOURNAL_CHANGED")
	}
	return nil
}

// Fixed proxies can be serialized as one address or an exact symmetric
// HTTP/HTTPS pair. For a representation change require independent proof
// in the protected endpoint record as well as a complete matching lease.
func matchesOwnerEntry(current, entry wp.OwnerProxyState, ep *ownerAuthorityEndpoints) bool {
	if current == entry {
		return true
	}
	if ep == nil || ep.LocalOnly || current.Flags != 3 || entry.Flags != 3 || current.PAC != "" || entry.PAC != "" || current.Bypass != entry.Bypass || !ownedAuthorityProxy(current) {
		return false
	}
	a := authorityServerAddress(entry.Server)
	return a != "" && authorityServerAddress(current.Server) == a && (ep.Primary == a || slices.Contains(ep.Compatibility, a))
}

func restoreOwnerLease(ctx context.Context, path, owner string, lease *ownerProxyLease, exchange ownerProxyExchange) error {
	dir := filepath.Dir(path)
	ep, err := readAuthorityEndpoints(dir, owner)
	if err != nil {
		return err
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	if current != lease.Original {
		if !matchesOwnerEntry(current, lease.Installed, ep) && (lease.Previous == nil || !matchesOwnerEntry(current, *lease.Previous, ep)) {
			return errOwnerProxyForeign
		}
		if err := leaseMatches(path, owner, lease); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		actual, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner, Expected: &current, Desired: &lease.Original})
		if err != nil {
			return err
		}
		if actual != lease.Original {
			return errors.New("OWNER_PROXY_RESTORE_READBACK_MISMATCH")
		}
		// Verify separately. A reply can be stale or lost after a successful write.
		actual, err = exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
		if err != nil {
			return err
		}
		if actual != lease.Original {
			return errOwnerProxyForeign
		}
	}
	if err := leaseMatches(path, owner, lease); err != nil {
		return err
	}
	if err := retireLegacyEndpoint(dir, owner, ep); err != nil {
		return err
	}
	if err := leaseMatches(path, owner, lease); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return errors.New("OWNER_PROXY_JOURNAL_REMOVE_FAILED")
	}
	return nil
}

func retireLegacyEndpoint(directory, owner string, seen *ownerAuthorityEndpoints) error {
	if seen == nil || seen.LocalOnly {
		return nil
	}
	ep, err := readAuthorityEndpoints(directory, owner)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(ep, seen) {
		return errors.New("OWNER_PROXY_ENDPOINTS_CHANGED")
	}
	ep.LocalOnly = true
	return writeAuthorityEndpoints(directory, *ep)
}

// Losing a journal never gives permission to edit WinINET. Even if the
// endpoint looks exactly like an old installation, another application
// could own the same port today. Flag a possible dependency for review.
func checkLegacyEndpoint(ctx context.Context, dir, owner string, exchange ownerProxyExchange) error {
	ep, err := readAuthorityEndpoints(dir, owner)
	if err != nil || ep == nil || ep.LocalOnly {
		return err
	}
	current, err := exchange(ctx, wp.OwnerProxyCommand{Owner: owner})
	if err != nil {
		return err
	}
	for _, a := range append([]string{ep.Primary}, ep.Compatibility...) {
		if strings.Contains(current.Server, a) || strings.Contains(current.PAC, a) || authorityAddress(current.PAC) == a {
			return recoveryMissing
		}
	}
	return retireLegacyEndpoint(dir, owner, ep)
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
	return releaseOwnerProxy(ctx, path, owner, exchange, loopbacks...)
}

func ResetStaleOwnerProxy(m Manifest) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return releaseOwnerProxy(ctx, filepath.Join(m.StateDirectory, "browser-owner-proxy.json"), m.OwnerSID, exchangeOwnerProxy, newNativeLoopback(m.StateDirectory))
}
