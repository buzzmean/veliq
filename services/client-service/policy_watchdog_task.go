package clientservice

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"strings"
	"unicode/utf16"
)

// Read only the exact owned task. A same-named foreign task is never started.
func validPolicyWatchdogTask(raw []byte, binaryPath, manifestPath string) bool {
	if len(raw) > 256*1024 {
		return false
	}
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		if len(raw)%2 != 0 {
			return false
		}
		u := make([]uint16, 0, (len(raw)-2)/2)
		for i := 2; i < len(raw); i += 2 {
			u = append(u, binary.LittleEndian.Uint16(raw[i:]))
		}
		raw = []byte(string(utf16.Decode(u)))
	}
	text := strings.ReplaceAll(string(raw), `encoding="UTF-16"`, `encoding="UTF-8"`)
	// Decode action children explicitly: encoding/xml's ",any" also detects
	// ComHandler/extra actions instead of silently selecting one Exec.
	var exact struct {
		XMLName     xml.Name
		Description string `xml:"RegistrationInfo>Description"`
		Principals  []struct {
			User string `xml:"UserId"`
		} `xml:"Principals>Principal"`
		Actions struct {
			All []struct {
				XMLName   xml.Name
				Command   string `xml:"Command"`
				Arguments string `xml:"Arguments"`
			} `xml:",any"`
		} `xml:"Actions"`
	}
	if xml.Unmarshal([]byte(text), &exact) != nil || exact.XMLName.Local != "Task" || exact.XMLName.Space != "http://schemas.microsoft.com/windows/2004/02/mit/task" ||
		exact.Description != "VELIQ_OWNED_POLICY_WATCHDOG_V1" || len(exact.Principals) != 1 || exact.Principals[0].User != "S-1-5-18" || len(exact.Actions.All) != 1 {
		return false
	}
	a := exact.Actions.All[0]
	return a.XMLName.Local == "Exec" && strings.EqualFold(a.Command, binaryPath) && a.Arguments == `-browser-policy-watchdog -config "`+manifestPath+`"`
}

var errPolicyWatchdogForeignTask = errors.New("WATCHDOG_FOREIGN_TASK_PRESERVED")
