//go:build windows

package clientservice

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func warzoneHostsPath() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "drivers", "etc", "hosts"), nil
}

var warzoneHostsMu sync.Mutex
var pendingHostsFlush = hostsFlushState{} // guarded by warzoneHostsMu

func updateWarzoneHosts(path string, on bool, flush func() error) error {
	return updateManagedHosts(path, func(data []byte) ([]byte, error) { return warzoneHosts(data, on) }, flush)
}
func updateManagedHosts(path string, edit func([]byte) ([]byte, error), flush func() error) error {
	warzoneHostsMu.Lock()
	defer warzoneHostsMu.Unlock()
	for attempt := 0; ; attempt++ {
		err := replaceManagedHosts(path, edit, flush)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_LOCK_VIOLATION) || attempt >= 5 {
			return err
		}
		delay := min(100*time.Millisecond<<attempt, 800*time.Millisecond)
		slog.Warn("Повтор изменения hosts VELIQ", "attempt", attempt+1, "delay", delay, "error", err)
		time.Sleep(delay)
	}
}

// Каждая попытка заново читает файл и закрывает все дескрипторы до повтора.
func replaceManagedHosts(path string, edit func([]byte) ([]byte, error), flush func() error) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxManagedHostsSize {
		return errors.New("unsafe hosts file")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	next, err := edit(original)
	if err != nil {
		return err
	}
	return pendingHostsFlush.commit(path, original, next, func() error { return replaceHostsBytes(path, original, next) }, flush)
}
func replaceHostsBytes(path string, original, next []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".veliq-warzone-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(next)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	before, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(before, original) {
		return errors.New("hosts changed during Warzone update")
	}
	dst, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	src, err := windows.UTF16PtrFromString(tmp.Name())
	if err != nil {
		return err
	}
	// ReplaceFile preserves the original ACL and attributes. Never fall back
	// to truncating the live file if the atomic replacement is refused.
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")
	ok, _, err := proc.Call(uintptr(unsafe.Pointer(dst)), uintptr(unsafe.Pointer(src)), 0, 0, 0, 0)
	if ok == 0 {
		return err
	}
	return nil
}

func systemWarzoneHosts(on bool) error {
	path, err := warzoneHostsPath()
	if err != nil {
		return err
	}
	return updateWarzoneHosts(path, on, flushManagedDNS)
}
func flushManagedDNS() error {
	ok, _, err := windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache").Call()
	if ok == 0 {
		return err
	}
	return nil
}

func ResetWarzoneHosts() error { return systemWarzoneHosts(false) }
func (c *Controller) ConfigureWarzone() {
	c.warzone = &warzoneForwarder{hosts: systemWarzoneHosts, open: c.openWarzone, listen: func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.2:443") }}
}

func ResetContinuityHosts() error { return systemContinuityHosts(nil) }
func systemContinuityHosts(names []string) error {
	path, err := warzoneHostsPath()
	if err != nil {
		return err
	}
	return updateManagedHosts(path, func(data []byte) ([]byte, error) { return continuityHosts(data, names) }, flushManagedDNS)
}
func (c *Controller) ConfigureContinuity(names []string) {
	if c.BrowserOwnerSID == "" {
		return
	}
	manual := len(names) == 0
	if manual {
		names = trialNames()
	}
	names = slices.Clone(names)
	publish := func(active []string) error {
		if active != nil {
			return systemContinuityHosts(active)
		}
		path, err := warzoneHostsPath()
		if err != nil {
			return err
		}
		return updateManagedHosts(path, func(data []byte) ([]byte, error) { return removeContinuitySession(data, names) }, flushManagedDNS)
	}
	c.continuity = &continuityPilot{manual: manual, names: names, publish: publish, start: func(ctx context.Context, names []string) (*continuitySession, error) {
		if !c.activationNetworkAllowed() {
			return nil, errContinuityScope
		}
		if len(c.relayCandidates(c.gameMeasurementNetwork())) == 0 {
			return nil, errContinuityNoRelay
		}
		return startContinuityListeners(ctx, names, c.continuityEndpoint, continuityTLSBindings())
	}}
}
