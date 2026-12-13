//go:build windows

package clientservice

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var createPolicyKey = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// InitializeUpdatePolicy is called by elevated Setup only after commit.
// The CLI accepts no key path, user input, or desired value.
func InitializeUpdatePolicy() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return windows.ERROR_ACCESS_DENIED
	}
	return createUpdateDefault(registry.LOCAL_MACHINE, `SOFTWARE\VELIQ`)
}

func createUpdateDefault(root registry.Key, parentName string) error {
	parent, _, err := registry.CreateKey(root, parentName, registry.CREATE_SUB_KEY|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer parent.Close()
	// Apply the protected descriptor at creation. RegCreateKeyEx ignores it
	// for existing keys. Use the disposition from the same call, never a prior
	// existence check, to avoid racing a concurrent administrator.
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString("ClubUpdates")
	if err != nil {
		return err
	}
	var k registry.Key
	var disposition uint32
	rc, _, _ := createPolicyKey.Call(uintptr(parent), uintptr(unsafe.Pointer(name)), 0, 0, 0,
		registry.QUERY_VALUE|registry.SET_VALUE|windows.READ_CONTROL|registry.WOW64_64KEY,
		uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&disposition)))
	runtime.KeepAlive(sd)
	if rc != 0 {
		return syscall.Errno(rc)
	}
	defer k.Close()
	switch disposition {
	case 2: // REG_OPENED_EXISTING_KEY
		_, err = readManagedUpdatePolicyKey(k)
		return err
	case 1: // REG_CREATED_NEW_KEY
	default:
		return errors.New("unknown registry disposition")
	}
	// Verify the exact descriptor accepted by the updater before arming.
	actual, err := windows.GetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if !managedUpdatePolicyACL(actual) {
		return errors.New("unexpected update policy ACL")
	}
	if err = k.SetDWordValue("Version", 1); err != nil {
		return err
	}
	if err = k.SetDWordValue("AutoInstall", 1); err != nil {
		return err
	}
	enabled, err := readManagedUpdatePolicyKey(k)
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("update policy readback failed")
	}
	return nil
}
