//go:build windows

package clientservice

import (
	"context"
	wp "github.com/buzzmean/veliq/platform/windows"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// One bounded call per SCM start. No browser/process enumeration or network.
func StartOwnedPolicyWatchdog(manifestPath string) error {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, exe, "/Query", "/TN", "VELIQ-BrowserPolicyWatchdog", "/XML").Output()
	if err != nil {
		return err
	} // New installation registers it after first start.
	if !validPolicyWatchdogTask(raw, filepath.Join(filepath.Dir(manifestPath), "veliq-service.exe"), manifestPath) {
		return errPolicyWatchdogForeignTask
	}
	return exec.CommandContext(ctx, exe, "/Run", "/TN", "VELIQ-BrowserPolicyWatchdog").Run()
}
func policyWatchdogHostStopped() bool { return wp.BrowserRecoveryServiceState() == "STOPPED" }
