//go:build !windows

package clientservice

import "errors"

func readManagedUpdatePolicy() (bool, error) { return false, nil }

func InitializeUpdatePolicy() error { return errors.ErrUnsupported }
