package clientservice

import (
	"os"
	"testing"
)

func TestReleaseControlPlaneFallbackSelection(t *testing.T) {
	oldPrimary, oldFallback := releaseControlPlaneFallbackPrimary, releaseControlPlaneFallbackAddr
	t.Cleanup(func() {
		releaseControlPlaneFallbackPrimary, releaseControlPlaneFallbackAddr = oldPrimary, oldFallback
	})
	const primary = "https://192.0.2.10:8443"
	const fallback = "192.0.2.20:18443"
	const alternate = "192.0.2.30:18443"
	for _, tc := range []struct {
		name, bound, shipped, origin, local, want string
	}{
		{"ordinary build", "", "", primary, "", ""},
		{"incomplete build", primary, "", primary, "", ""},
		{"installed manifest", primary, fallback, primary, "", fallback},
		{"installed manifest trailing slash", primary, fallback, primary + "/", "", fallback},
		{"other origin", primary, fallback, "https://192.0.2.11:8443", "", ""},
		{"other port", primary, fallback, "https://192.0.2.10:443", "", ""},
		{"other base path", primary, fallback, primary + "/other", "", ""},
		{"existing override", primary, fallback, primary, alternate, alternate},
		{"disabled explicitly", primary, fallback, primary, "off", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			releaseControlPlaneFallbackPrimary, releaseControlPlaneFallbackAddr = tc.bound, tc.shipped
			if got := effectiveControlPlaneFallback(Manifest{ControlPlaneURL: tc.origin, ControlPlaneFallbackAddr: tc.local}); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReleaseControlPlaneFallbackLinkerInputs(t *testing.T) {
	addr := os.Getenv("VELIQ_TEST_LINKED_FALLBACK")
	if addr == "" {
		t.Skip("explicit build-time test pair not requested")
	}
	if got := effectiveControlPlaneFallback(Manifest{ControlPlaneURL: "https://192.0.2.10:8443"}); got != addr {
		t.Fatalf("linked fallback got %q, want %q", got, addr)
	}
}
