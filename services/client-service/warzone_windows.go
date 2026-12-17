//go:build windows

package clientservice

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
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
	return updateManagedHostsFor("", path, edit, flush)
}

func updateManagedHostsFor(dir, path string, edit func([]byte) ([]byte, error), flush func() error) error {
	warzoneHostsMu.Lock()
	defer warzoneHostsMu.Unlock()
	if dir != "" {
		unlock, err := lockMaintenance(`Global\VELIQ.ManagedHosts.v1`)
		if err != nil {
			return err
		}
		defer unlock()
	}
	for attempt := 0; ; attempt++ {
		err := replaceManagedHosts(dir, path, edit, flush)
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
func replaceManagedHosts(dir, path string, edit func([]byte) ([]byte, error), flush func() error) error {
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
	var journal hostsFlushJournal
	if dir != "" {
		journal = newHostsFlushJournal(dir, path, security.text)
	}
	err = pendingHostsFlush.publish(journal, path, original, next, func() error {
		if err := replaceHostsBytes(path, info, security, original, next); err != nil {
			return err
		}
		pendingHostsSecurity[path] = security.text
		return nil
	}, func() error {
		if err := security.verify(path); err != nil {
			return err
		}
		return verifyHostsBytes(path, nil, next)
	}, flush)
	if err == nil {
		delete(pendingHostsSecurity, path)
	}
	return err
}
func replaceHostsBytes(path string, info os.FileInfo, security managedSecurity, original, next []byte) (result error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".veliq-warzone-*")
	if err != nil {
		return err
	}
	staged, err := tmp.Stat()
	if err != nil {
		return errors.Join(err, tmp.Close())
	}
	defer func() {
		if result == nil {
			return
		} // successful ReplaceFileW consumed the staging file
		now, e := os.Lstat(tmp.Name())
		if os.IsNotExist(e) {
			return
		}
		if e != nil || !now.Mode().IsRegular() || !os.SameFile(staged, now) {
			result = errors.Join(result, errors.New("hosts staging file changed"), e)
			return
		}
		result = errors.Join(result, os.Remove(tmp.Name()))
	}()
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
	if err := verifyHostsBytes(tmp.Name(), staged, next); err != nil {
		return err
	}
	if err := security.verify(path); err != nil {
		return err
	}
	if err := verifyHostsBytes(path, info, original); err != nil {
		return err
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

func editSystemHosts(dir string, edit func([]byte) ([]byte, error)) error {
	if !filepath.IsAbs(dir) {
		return errHostsJournal
	}
	path, err := warzoneHostsPath()
	if err != nil {
		return err
	}
	return updateManagedHostsFor(dir, path, edit, flushManagedDNS)
}
func cleanupManagedHosts(m Manifest) error {
	names, _ := continuityConfiguration(m.ContinuityHTTPSNames)
	// Each independent block gets its own attempt, even if the other one is disputed.
	return errors.Join(
		editSystemHosts(m.StateDirectory, func(data []byte) ([]byte, error) { return warzoneHosts(data, false) }),
		editSystemHosts(m.StateDirectory, func(data []byte) ([]byte, error) { return removeContinuitySession(data, names) }),
	)
}
func flushManagedDNS() error {
	ok, _, err := windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache").Call()
	if ok == 0 {
		return err
	}
	return nil
}

func (c *Controller) ConfigureWarzone() {
	hosts := func(on bool) error {
		return editSystemHosts(filepath.Dir(c.customPath), func(data []byte) ([]byte, error) { return warzoneHosts(data, on) })
	}
	c.warzone = &warzoneForwarder{hosts: hosts, open: c.openWarzone, listen: func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.2:443") }}
}

func (c *Controller) ConfigureContinuity(names []string) {
	if c.BrowserOwnerSID == "" {
		return
	}
	names, manual := continuityConfiguration(names)
	publish := func(active []string) error {
		return editSystemHosts(filepath.Dir(c.customPath), func(data []byte) ([]byte, error) { return editContinuitySession(data, names, active) })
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
