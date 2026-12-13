package clientservice

import (
	"errors"
	"strings"

	"github.com/buzzmean/veliq/core/browserproxy"
)

var errChildProxyConflict = errors.New("existing client proxy configuration")

// Build a private environment for a consenting HTTPS client. The caller owns
// the child lifecycle. Do not edit the parent's environment, replace another
// proxy, remove exclusions or start processes from the privileged service.
func continuityEnvironment(listener *browserproxy.Server, base []string) ([]string, error) {
	if listener == nil || !listener.Listening() {
		return nil, errContinuityScope
	}
	addr := authorityServerAddress(listener.Address())
	if addr == "" {
		return nil, errContinuityScope
	}
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			return nil, errChildProxyConflict
		}
	}
	env := make([]string, len(base), len(base)+1)
	copy(env, base)
	return append(env, "HTTPS_PROXY=http://"+addr), nil
}
