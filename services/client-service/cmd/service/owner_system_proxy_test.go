package main

import (
	"bytes"
	"encoding/json"
	wp "github.com/buzzmean/veliq/platform/windows"
	"testing"
)

// All of these must be rejected before attempting to open a Windows session.
func TestWorkerRefusesNewSystemProxy(t *testing.T) {
	direct := wp.OwnerProxyState{Flags: 1}
	proxy := wp.OwnerProxyState{Flags: 3, Server: "127.0.0.1:12345"}
	other := wp.OwnerProxyState{Flags: 3, Server: "proxy.invalid:12345"}
	for _, case_ := range [][2]wp.OwnerProxyState{{direct, proxy}, {proxy, other}, {other, direct}, {direct, direct}} {
		raw, _ := json.Marshal(wp.OwnerProxyCommand{Owner: "fixture", Expected: &case_[0], Desired: &case_[1]})
		var out bytes.Buffer
		if err := runOwnerSystemProxy(bytes.NewReader(raw), &out); err == nil || err.Error() != "OWNER_PROXY_RESTORE_ONLY" || out.Len() != 0 {
			t.Fatal("unowned write admitted", err)
		}
	}
}
