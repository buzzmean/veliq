//go:build windows

package clientservice

import (
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var loopbackDLL = windows.NewLazySystemDLL("FirewallAPI.dll")
var loopbackGet = loopbackDLL.NewProc("NetworkIsolationGetAppContainerConfig")
var loopbackSet = loopbackDLL.NewProc("NetworkIsolationSetAppContainerConfig")
var loopbackEnum = loopbackDLL.NewProc("NetworkIsolationEnumAppContainers")
var loopbackFree = loopbackDLL.NewProc("NetworkIsolationFreeAppContainers")
var loopbackKernel = windows.NewLazySystemDLL("kernel32.dll")
var loopbackHeap = loopbackKernel.NewProc("GetProcessHeap")
var loopbackHeapFree = loopbackKernel.NewProc("HeapFree")

type nativeLoopback struct{}
type nativeCountPointer struct {
	Count   uint32
	Pointer unsafe.Pointer
}
type nativeAppContainer struct {
	SID, UserSID                   *windows.SID
	Name, DisplayName, Description *uint16
	Capabilities, Binaries         nativeCountPointer
	Directory, PackageFullName     *uint16
}

func newNativeLoopback(directory string) *uwpLoopback {
	return &uwpLoopback{path: filepath.Join(directory, "uwp-loopback.json"), backend: nativeLoopback{}}
}

func validLoopbackSID(s string) bool {
	_, err := windows.StringToSid(s)
	return err == nil && strings.HasPrefix(s, "S-1-15-2-")
}

func (nativeLoopback) Lock() (func(), error) {
	return lockMaintenance(`Global\VELIQ.UWPLoopback.v1`)
}

func lockMaintenance(id string) (func(), error) {
	// Mutex ownership is thread-affine on Windows.
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString(id)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateMutex(&sa, false, name)
	// x/sys returns a usable handle together with ERROR_ALREADY_EXISTS.
	if err != nil && (h == 0 || !errors.Is(err, windows.ERROR_ALREADY_EXISTS)) {
		runtime.UnlockOSThread()
		return nil, err
	}
	result, err := windows.WaitForSingleObject(h, 3000)
	if err != nil || result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED {
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, errors.New("MAINTENANCE_LOCK_UNAVAILABLE")
	}
	return func() { windows.ReleaseMutex(h); windows.CloseHandle(h); runtime.UnlockOSThread() }, nil
}

func (nativeLoopback) Installed() (map[string]string, error) {
	var count uint32
	var data *nativeAppContainer
	if err := loopbackEnum.Find(); err != nil {
		return nil, err
	}
	if err := loopbackFree.Find(); err != nil {
		return nil, err
	}
	code, _, _ := loopbackEnum.Call(1, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&data)))
	if code != 0 {
		return nil, syscall.Errno(code)
	}
	if data != nil {
		defer loopbackFree.Call(uintptr(unsafe.Pointer(data)))
	}
	if count > 65536 || count != 0 && data == nil {
		return nil, errors.New("UWP_LOOPBACK_ENUM_INVALID")
	}
	result := map[string]string{}
	for _, app := range unsafe.Slice(data, int(count)) {
		family := windows.UTF16PtrToString(app.Name)
		if !slices.Contains(uwpProxyPackages, family) || app.SID == nil || windows.UTF16PtrToString(app.PackageFullName) == "" {
			continue
		}
		sid := app.SID.String()
		if !validLoopbackSID(sid) {
			return nil, errors.New("UWP_LOOPBACK_PACKAGE_SID_INVALID")
		}
		result[family] = sid
	}
	return result, nil
}

func (nativeLoopback) Read() ([]loopbackSID, error) {
	var count uint32
	var data *windows.SIDAndAttributes
	if err := loopbackGet.Find(); err != nil {
		return nil, err
	}
	code, _, _ := loopbackGet.Call(uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&data)))
	if code != 0 {
		return nil, syscall.Errno(code)
	}
	if count > 65536 || count != 0 && data == nil {
		return nil, errors.New("UWP_LOOPBACK_CONFIG_INVALID")
	}
	// Per Microsoft: free each SID and the array with the process heap.
	defer func() {
		heap, _, _ := loopbackHeap.Call()
		for _, v := range unsafe.Slice(data, int(count)) {
			if v.Sid != nil {
				loopbackHeapFree.Call(heap, 0, uintptr(unsafe.Pointer(v.Sid)))
			}
		}
		if data != nil {
			loopbackHeapFree.Call(heap, 0, uintptr(unsafe.Pointer(data)))
		}
	}()
	result := make([]loopbackSID, 0, count)
	for _, v := range unsafe.Slice(data, int(count)) {
		if v.Sid == nil {
			return nil, errors.New("UWP_LOOPBACK_CONFIG_INVALID")
		}
		result = append(result, loopbackSID{SID: v.Sid.String(), Attributes: v.Attributes})
	}
	return result, nil
}

func (nativeLoopback) Set(entries []loopbackSID) error {
	if err := loopbackSet.Find(); err != nil {
		return err
	}
	values := make([]windows.SIDAndAttributes, len(entries))
	for i, v := range entries {
		sid, err := windows.StringToSid(v.SID)
		if err != nil {
			return err
		}
		values[i] = windows.SIDAndAttributes{Sid: sid, Attributes: v.Attributes}
	}
	var ptr *windows.SIDAndAttributes
	if len(values) != 0 {
		ptr = &values[0]
	}
	code, _, _ := loopbackSet.Call(uintptr(len(values)), uintptr(unsafe.Pointer(ptr)))
	runtime.KeepAlive(values)
	if code != 0 {
		return syscall.Errno(code)
	}
	return nil
}
