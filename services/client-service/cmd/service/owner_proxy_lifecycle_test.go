package main

import (
	"errors"
	"testing"
)

func TestOwnerProxyFinalCleanupOnEveryExit(t *testing.T) {
	for _, mode := range []string{"stop", "error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			sequence := ""
			err := withOwnerProxyCleanup(func() error { sequence += "C"; return nil }, func() error {
				sequence += "R"
				switch mode {
				case "panic":
					panic("service failed")
				case "error":
					return errors.New("startup failed")
				}
				return nil
			})
			if sequence != "RC" || (err == nil) != (mode == "stop") {
				t.Fatalf("sequence=%s error=%v", sequence, err)
			}
		})
	}
}
