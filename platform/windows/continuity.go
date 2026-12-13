package windowsplatform

import (
	"path"
	"strings"
)

// Labels are for local diagnostics only. Never grant permissions by basename.
func ContinuityRole(exe string) string {
	switch strings.ToLower(path.Base(strings.ReplaceAll(exe, "\\", "/"))) {
	case "chatgpt.exe":
		return "chat"
	case "codex.exe":
		return "codex"
	case "discord.exe":
		return "voice"
	case "chrome.exe", "msedge.exe", "firefox.exe":
		return "browser"
	default:
		return "other"
	}
}

type StopRoles struct {
	Chat    int `json:"chat"`
	Codex   int `json:"codex"`
	Voice   int `json:"voice"`
	Browser int `json:"browser"`
	Other   int `json:"other"`
}

func (s *ShutdownInventory) countEntry(e *tcpEntry) {
	s.countTCP(e.local != nil, e.upstream != nil)
	if e.local == nil || e.upstream == nil {
		return
	}
	v := &s.BothByRole
	switch ContinuityRole(e.identity.Path) {
	case "chat":
		v.Chat++
	case "codex":
		v.Codex++
	case "voice":
		v.Voice++
	case "browser":
		v.Browser++
	default:
		v.Other++
	}
}
