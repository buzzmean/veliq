//go:build windows

package windowsplatform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	// QueryServiceConfig ограничена 8 КиБ. Дополнительные параметры
	// пользовательских служб для драйвера ядра не требуются.
	var buf [8192]byte
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	var needed uint32
	if err = windows.QueryServiceConfig(h, cfg, uint32(len(buf)), &needed); err != nil {
		return err
	}
	image := strings.TrimPrefix(strings.Trim(windows.UTF16PtrToString(cfg.BinaryPathName), "\""), `\??\`)
	want, err := os.Stat(filepath.Join(f.Directory, "WinDivert64.sys"))
	if err != nil {
		return err
	}
	actual, err := os.Stat(image)
	if err != nil {
		return err
	}
	if cfg.ServiceType != windows.SERVICE_KERNEL_DRIVER || !filepath.IsAbs(f.Directory) || !os.SameFile(want, actual) {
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
