//go:build !windows

package windowsplatform

import "context"

func GameGuardPresence() (bool, error) { return false, nil }

func ProcessImageNames() ([]string, error)                 { return nil, ErrUnavailable }
func StopCaptureDriver(context.Context, DriverFiles) error { return ErrUnavailable }
