//go:build windows

package clientservice

import (
	"os/exec"
	"syscall"
)

// The verified Setup runs detached as SYSTEM in update mode: it replaces this
// service (stop/start) and the GUI files without any interactive owner checks.
func launchUpdateSetup(path string) error { return launchUpdateSetupObserved(path, nil) }

func launchUpdateSetupObserved(path string, exited func()) error {
	return startUpdateSetup(path, false, false, exited)
}

func launchManagedUpdateSetupObserved(path string, exited func()) error {
	return startUpdateSetup(path, true, false, exited)
}

func launchSilentSetup(path string, exited func()) error {
	return startUpdateSetup(path, true, true, exited)
}
func startUpdateSetup(path string, managed, silent bool, exited func()) error {
	args := []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOCLOSEAPPLICATIONS", "/UPDATE=1"}
	if managed {
		args = append(args, "/BACKGROUNDUPDATE=1")
	}
	if silent {
		args = append(args, "/SILENTUPDATEV1=1")
	}
	cmd := exec.Command(path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008 | 0x00000200} // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
	if err := cmd.Start(); err != nil {
		return err
	}
	if exited == nil {
		return cmd.Process.Release()
	}
	go func() { _ = cmd.Wait(); exited() }()
	return nil
}
