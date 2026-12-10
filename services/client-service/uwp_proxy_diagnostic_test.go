package clientservice

import (
	"github.com/buzzmean/veliq/core/browserproxy"
	"testing"
)

func TestStoreProxyEvidenceRequiresBidirectionalData(t *testing.T) {
	r := browserproxy.Record{Owner: browserproxy.Owner{PID: 7, Birth: 9, Exe: "WinStore.App.exe"}, Sent: 100, Received: 200, Result: "TUNNEL_CLOSED"}
	if !storeProxyExchanged(r) {
		t.Fatal("missing bidirectional evidence")
	}
	for _, change := range []func(*browserproxy.Record){
		func(r *browserproxy.Record) { r.Sent = 0 },
		func(r *browserproxy.Record) { r.Received = 0 },
		func(r *browserproxy.Record) { r.Owner.PID = 0 },
		func(r *browserproxy.Record) { r.Owner.Birth = 0 },
		func(r *browserproxy.Record) { r.Owner.Exe = "other.exe" },
		func(r *browserproxy.Record) { r.Result = "UPSTREAM_OPEN_FAILED" },
	} {
		copy := r
		change(&copy)
		if storeProxyExchanged(copy) {
			t.Fatal("false Store success evidence")
		}
	}
}
