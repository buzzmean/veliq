//go:build !windows

package clientservice

import "time"

func windowsUptime() time.Duration { return -1 }
