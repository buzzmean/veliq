//go:build !windows

package clientservice

import "errors"

func launchSilentSetup(path, attempt string, exited func()) error { return launchUpdateSetup(path) }
func idleWindowsSessions() bool                                   { return false }

func launchUpdateSetup(string) error { return errors.New("UPDATE_UNSUPPORTED_PLATFORM") }

func launchUpdateSetupObserved(path, attempt string, exited func()) error {
	return launchUpdateSetup(path)
}

func launchManagedUpdateSetupObserved(path, attempt string, exited func()) error {
	return launchUpdateSetup(path)
}
