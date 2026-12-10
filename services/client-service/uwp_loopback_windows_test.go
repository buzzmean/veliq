//go:build windows

package clientservice

import (
	"os"
	"testing"
)

// Explicit opt-in; reads the real API, never changes exemptions or WinINET.
func TestUWPLoopbackNativeReadOnly(t *testing.T) {
	if os.Getenv("VELIQ_UWP_READONLY_CHECK") != "1" {
		t.Skip("native read-only inventory not requested")
	}
	b := nativeLoopback{}
	installed, err := b.Installed()
	if err != nil {
		t.Fatal(err)
	}
	current, err := b.Read()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("exemptions=%d installed_allowlisted=%d", len(current), len(installed))
	for _, family := range uwpProxyPackages {
		_, ok := installed[family]
		t.Logf("%s installed=%t", family, ok)
	}
}
