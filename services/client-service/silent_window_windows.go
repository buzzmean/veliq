//go:build windows

package clientservice

import (
	"errors"
	"unsafe"

	wp "github.com/buzzmean/veliq/platform/windows"
	"golang.org/x/sys/windows"
)

func idleWindowsSessions() bool {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count) != nil {
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	if count == 0 || count > 256 || sessions == nil {
		return false
	}
	interactive := false
	for _, s := range unsafe.Slice(sessions, count) {
		if s.SessionID == 0 || s.State == windows.WTSListen {
			continue
		}
		var token windows.Token
		err := windows.WTSQueryUserToken(s.SessionID, &token)
		if err == nil {
			token.Close()
			interactive = true
			continue
		}
		if !errors.Is(err, windows.ERROR_NO_TOKEN) {
			return false
		}
	}
	return !interactive || wp.UserNetworkIdle()
}
