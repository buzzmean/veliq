package clientservice

import "errors"

// Public IPC sees only this bounded vocabulary. Do not send errors from
// Windows (they can contain paths, account names, or proxy settings).
var (
	recoveryProxy   = errors.New("SYSTEM_PROXY")
	recoveryPolicy  = errors.New("BROWSER_POLICY")
	recoveryUWP     = errors.New("UWP")
	recoveryHosts   = errors.New("HOSTS")
	recoveryCapture = errors.New("CAPTURE")
	recoveryGuard   = errors.New("BROWSER_GUARD")
	recoveryMissing = errors.New("MISSING_JOURNAL")
	recoveryOwner   = errors.New("PREVIOUS_OWNER")
)

func recoveryError(scope, err error) error {
	if err == nil {
		return nil
	}
	return errors.Join(scope, err)
}

func RecoveryIssues(err error) []string {
	if err == nil {
		return nil
	}
	var result []string
	if errors.Is(err, errOwnerSessionUnavailable) || errors.Is(err, recoveryOwner) {
		result = append(result, "OWNER_SESSION")
	}
	if errors.Is(err, errOwnerProxyForeign) {
		result = append(result, "FOREIGN_SETTINGS")
	}
	for _, scope := range []error{recoveryMissing, recoveryProxy, recoveryPolicy, recoveryUWP, recoveryHosts, recoveryCapture, recoveryGuard} {
		if errors.Is(err, scope) {
			result = append(result, scope.Error())
		}
	}
	if len(result) == 0 {
		return []string{"UNCONFIRMED"}
	}
	return result
}
