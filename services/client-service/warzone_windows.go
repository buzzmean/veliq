//go:build windows

package clientservice

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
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

func updateWarzoneHosts(path string, on bool, flush func() error) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return errors.New("unsafe hosts file")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	next, err := warzoneHosts(original, on)
	if err != nil || bytes.Equal(original, next) {
		return err
	}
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
	return flush()
}

func systemWarzoneHosts(on bool) error {
	path, err := warzoneHostsPath()
	if err != nil {
		return err
	}
	return updateWarzoneHosts(path, on, func() error {
		ok, _, err := windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache").Call()
		if ok == 0 {
			return err
		}
		return nil
	})
}

func ResetWarzoneHosts() error { return systemWarzoneHosts(false) }
func (c *Controller) ConfigureWarzone() {
	c.warzone = &warzoneForwarder{hosts: systemWarzoneHosts, open: c.openWarzone, listen: func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.2:443") }}
}
