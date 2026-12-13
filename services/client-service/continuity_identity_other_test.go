//go:build !windows

package clientservice

import (
	"context"
	"github.com/buzzmean/veliq/core/browserproxy"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net/netip"
	"testing"
)

func fixtureIdentity(_ *testing.T, c *Controller, a *continuityTLS, pid uint32) {
	id := wp.ProcessIdentity{PID: pid, CreationTime: 9, Path: "C:/Apps/fixture.exe"}
	a.authorize = func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
		return browserproxy.Owner{PID: pid, Birth: id.CreationTime, Exe: id.Path, Profile: "owner-system-passthrough"}, nil
	}
	a.plan = func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
		return c.authorityPlanForOwner(ctx, id, q)
	}
	a.open = c.openPriorityProxy
}
