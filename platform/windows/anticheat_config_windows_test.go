package windowsplatform

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Exercise the real SCM marshaller without stopping or changing a service.
func TestCaptureServiceImage(t *testing.T) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString("EventLog")
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(h)
	for range 32 {
		kind, image, err := captureServiceImage(h)
		if err != nil || kind == 0 || image == "" {
			t.Fatalf("service config: type=%d image=%q err=%v", kind, image, err)
		}
	}
}
