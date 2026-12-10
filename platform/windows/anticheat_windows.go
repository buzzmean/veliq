//go:build windows

package windowsplatform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func ProcessImageNames() ([]string, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	p := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var out []string
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		out = append(out, windows.UTF16ToString(p.ExeFile[:]))
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return out, nil
}

// Reuse the read-only Toolhelp/SCM scan even when capture is stopped. Never
// open anti-cheat process memory or stop/reconfigure an anti-cheat service.
func GameGuardPresence() (bool, error) {
	s := gameProcessGuard()
	if s.GameGuardActive() {
		return true, nil
	}
	if s.Error != "" || s.AntiCheatQueryError != "" {
		return false, errors.New("GAMEGUARD_STATUS_UNAVAILABLE")
	}
	return false, nil
}

// SCM опрашивается с минимальными правами. Чужой образ драйвера не останавливаем.
func StopCaptureDriver(ctx context.Context, f DriverFiles) error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString("WinDivert")
	h, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_STOP)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	s := mgr.Service{Name: "WinDivert", Handle: h}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	serviceType, image, err := captureServiceImage(h)
	if err != nil {
		return err
	}
	want, err := os.Stat(filepath.Join(f.Directory, "WinDivert64.sys"))
	if err != nil {
		return err
	}
	actual, err := os.Stat(image)
	if err != nil {
		return err
	}
	if serviceType != windows.SERVICE_KERNEL_DRIVER || !filepath.IsAbs(f.Directory) || !os.SameFile(want, actual) {
		return errors.New("чужой образ WinDivert")
	}
	if st.State != svc.StopPending {
		if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		st, err = s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func captureServiceImage(h windows.Handle) (uint32, string, error) {
	// QueryServiceConfig ограничена 8 КиБ. Дополнительные параметры
	// пользовательских служб для драйвера ядра не требуются.
	// QueryServiceConfigW writes a pointer-aligned struct and absolute pointers
	// into the same allocation. Keep that allocation aligned and stationary.
	var buf [8192 / unsafe.Sizeof(uintptr(0))]uintptr
	var pin runtime.Pinner
	pin.Pin(&buf[0])
	defer pin.Unpin()
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	var needed uint32
	if err := windows.QueryServiceConfig(h, cfg, uint32(unsafe.Sizeof(buf)), &needed); err != nil {
		return 0, "", err
	}
	image := strings.TrimPrefix(strings.Trim(windows.UTF16PtrToString(cfg.BinaryPathName), "\""), `\??\`)
	return cfg.ServiceType, image, nil
}
