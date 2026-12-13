//go:build windows

package clientservice

import (
	"bytes"
	"context"
	"errors"
	"io"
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
var pendingHostsSecurity = map[string]string{} // guarded by warzoneHostsMu
var pendingHostsFlush = hostsFlushState{}      // guarded by warzoneHostsMu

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
	security, err := managedFileSecurity(path)
	if err != nil {
		return err
	}
	if expected, ok := pendingHostsSecurity[path]; ok && expected != security.text {
		return errManagedSecurity
	}
	// Lstat can defer loading the Windows file ID until SameFile. Pin it
	// through the same handle used to read the bytes, before invoking edit.
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err = f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() || info.Size() > maxManagedHostsSize {
		return errors.Join(errors.New("unsafe hosts file"), f.Close())
	}
	original, err := io.ReadAll(io.LimitReader(f, maxManagedHostsSize+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if len(original) > maxManagedHostsSize {
		return errManagedHostsSize
	}
	next, err := edit(original)
	if err != nil {
		return err
	}
	return pendingHostsFlush.commit(path, original, next, func() error {
		if err := replaceHostsBytes(path, info, security, original, next); err != nil {
			return err
		}
		pendingHostsSecurity[path] = security.text
		return nil
	}, func() error {
		if err := security.verify(path); err != nil {
			return err
		}
		if err := flush(); err != nil {
			return err
		}
		delete(pendingHostsSecurity, path)
		return nil
	})
}
func replaceHostsBytes(path string, info os.FileInfo, security managedSecurity, original, next []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".veliq-warzone-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := security.prepare(tmp.Name()); err != nil {
		return errors.Join(err, tmp.Close())
	}
	_, err = tmp.Write(next)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := security.verify(tmp.Name()); err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return errors.New("hosts identity changed")
	}
	if err := security.verify(path); err != nil {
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
	// Do not truncate the live file. Verify the published descriptor before flushing DNS.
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
