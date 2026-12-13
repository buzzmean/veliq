//go:build windows

package clientservice

import (
	"errors"
	"golang.org/x/sys/windows"
)

type managedSecurity struct {
	sd   *windows.SECURITY_DESCRIPTOR
	text string
}

var errManagedSecurity = errors.New("managed file security mismatch")

func managedFileSecurity(path string) (managedSecurity, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return managedSecurity{}, err
	}
	text := sd.String()
	if text == "" {
		return managedSecurity{}, errManagedSecurity
	}
	return managedSecurity{sd, text}, nil
}

func (s managedSecurity) verify(path string) error {
	actual, err := managedFileSecurity(path)
	if err != nil {
		return err
	}
	if actual.text != s.text {
		return errManagedSecurity
	}
	return nil
}

// Only the empty staging file may receive a descriptor. Never rewrite the
// live file's permissions, acquire privileges or relax the target ACL.
func (s managedSecurity) prepare(stage string) error {
	got, err := managedFileSecurity(stage)
	if err != nil {
		return err
	}
	if got.text == s.text {
		return nil
	}
	acl, _, err := s.sd.DACL()
	if err != nil || acl == nil {
		return errManagedSecurity
	}
	control, _, err := s.sd.Control()
	if err != nil {
		return err
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	owner, _, err := s.sd.Owner()
	if err != nil || owner == nil {
		return errManagedSecurity
	}
	group, _, err := s.sd.Group()
	if err != nil || group == nil {
		return errManagedSecurity
	}
	currentOwner, _, err := got.sd.Owner()
	if err != nil || currentOwner == nil {
		return errManagedSecurity
	}
	currentGroup, _, err := got.sd.Group()
	if err != nil || currentGroup == nil {
		return errManagedSecurity
	}
	if owner.Equals(currentOwner) {
		owner = nil
	} else {
		flags |= windows.OWNER_SECURITY_INFORMATION
	}
	if group.Equals(currentGroup) {
		group = nil
	} else {
		flags |= windows.GROUP_SECURITY_INFORMATION
	}
	if err = windows.SetNamedSecurityInfo(stage, windows.SE_FILE_OBJECT, flags, owner, group, acl, nil); err != nil {
		return err
	}
	return s.verify(stage)
}
