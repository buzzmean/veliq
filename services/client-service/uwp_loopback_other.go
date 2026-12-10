//go:build !windows

package clientservice

func newNativeLoopback(string) *uwpLoopback { return nil }
func validLoopbackSID(s string) bool        { return len(s) > 0 }
