package browserproxy

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func TestRecoveryOccupiedPortSelectsDistinctBoundSocket(t *testing.T) {
	primary, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	auth := func(context.Context, netip.AddrPort, netip.AddrPort, RecoverySettings) (Owner, error) {
		return Owner{}, ErrOwnerProfile
	}
	r, err := ListenRecovery(context.Background(), primary.Addr().String(), auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Address() == primary.Addr().String() {
		t.Fatal("reused primary port")
	}
	if err = r.Configure(RecoverySettings{Primary: primary.Addr().String(), Profile: "fixture", Executable: "fixture.exe"}); err != nil {
		t.Fatal(err)
	}
	// Both sockets remain reserved; there is no free-port lookup race.
	for _, address := range []string{primary.Addr().String(), r.Address()} {
		l, e := net.Listen("tcp4", address)
		if e == nil {
			l.Close()
			t.Fatal("listener reservation lost")
		}
	}
}

func TestRecoveryInvalidAddressDoesNotFallback(t *testing.T) {
	auth := func(context.Context, netip.AddrPort, netip.AddrPort, RecoverySettings) (Owner, error) {
		return Owner{}, ErrOwnerProfile
	}
	if r, err := ListenRecovery(context.Background(), "invalid", auth, nil); err == nil {
		r.Close()
		t.Fatal("invalid address accepted")
	}
}
