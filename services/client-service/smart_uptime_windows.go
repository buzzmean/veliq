//go:build windows

package clientservice

import (
	"time"

	"golang.org/x/sys/windows"
)

func windowsUptime() time.Duration { return windows.DurationSinceBoot() }
