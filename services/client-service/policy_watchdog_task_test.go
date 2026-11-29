package clientservice

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestPolicyWatchdogTaskRearmRequiresExactOwnedAction(t *testing.T) {
	binaryPath := `C:\ProgramData\VELIQ\veliq-service.exe`
	manifest := `C:\ProgramData\VELIQ\service.json`
	raw := `<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Description>VELIQ_OWNED_POLICY_WATCHDOG_V1</Description></RegistrationInfo><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>` + binaryPath + `</Command><Arguments>-browser-policy-watchdog -config "` + manifest + `"</Arguments></Exec></Actions></Task>`
	if !validPolicyWatchdogTask([]byte(raw), binaryPath, manifest) {
		t.Fatal("owned task rejected")
	}
	for _, modified := range []string{strings.Replace(raw, "S-1-5-18", "S-1-5-21-100", 1), strings.Replace(raw, "VELIQ_OWNED_POLICY_WATCHDOG_V1", "FOREIGN", 1), strings.Replace(raw, "<Exec>", "<ComHandler>", 1), strings.Replace(raw, "</Actions>", "<Exec/></Actions>", 1), strings.Replace(raw, "-browser-policy-watchdog", "-other-mode", 1), strings.Replace(raw, "</Task>", "broken", 1)} {
		if validPolicyWatchdogTask([]byte(modified), binaryPath, manifest) {
			t.Fatal("foreign task accepted")
		}
	}
	utf16bytes := []byte{0xff, 0xfe}
	for _, n := range utf16.Encode([]rune(`<?xml version="1.0" encoding="UTF-16"?>` + raw)) {
		var v [2]byte
		binary.LittleEndian.PutUint16(v[:], n)
		utf16bytes = append(utf16bytes, v[:]...)
	}
	if !validPolicyWatchdogTask(utf16bytes, binaryPath, manifest) {
		t.Fatal("native XML encoding rejected")
	}
}
