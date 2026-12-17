package clientservice

import (
	"context"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestNoNewOwnerTunnelAfterNetworkStop(t *testing.T) {
	for _, state := range []string{"activation", "subscription", "exit", "emergency", "disabled"} {
		for _, name := range []string{"ordinary.example.org", "chatgpt.com"} {
			t.Run(state+"/"+name, func(t *testing.T) {
				c, id, q := compatConnectFixture(t)
				q.Host = name
				old, err := c.authorityPlanForOwner(c.ctx, id, q)
				if err != nil || !old.Enabled || old.Policy.Action == flowpolicy.Block {
					t.Fatal("missing active plan", err)
				}
				switch state {
				case "activation":
					c.activation.networkBlocked.Store(true)
				case "subscription":
					c.subscription.suspended.Store(true)
				case "exit":
					c.PrepareShutdown()
				case "disabled":
					c.activation.stopAutomatic.Store(true)
				case "emergency":
					c.emergencyStopped.Store(true)
				}
				if c.ownerSessionCurrent(c.activation.stopEpoch.Load()) {
					t.Fatal("network still allowed")
				}
				tuple := wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: old.Destination}
				if state != "disabled" && !reflect.DeepEqual(c.Classify(id, tuple), wp.Decision{}) {
					t.Fatal("Windows native flow intercepted")
				}
				stale, err := c.authorityPlanForOwner(c.ctx, id, q)
				if err != nil || stale.Enabled || stale.Policy.Action != flowpolicy.Block || stale.Destination.IsValid() {
					t.Fatal("old listener accepted new plan", stale.Policy.Action)
				}
				if conn, err := c.authorityOpen(c.ctx, q, old); conn != nil || err != errOwnerInactive {
					t.Fatal("late OPEN")
				}
				if conn, _, err := c.authorityOpenPlan(c.ctx, q, old); conn != nil || err != errOwnerInactive {
					t.Fatal("late browser OPEN")
				}
			})
		}
	}
}

func TestNoNewOwnerTunnelWhenStoppedDuringNameLookup(t *testing.T) {
	c, id, q := compatConnectFixture(t)
	original := c.BrowserResolver.Dial
	if original == nil {
		t.Fatal("fixture did not provide a resolver")
	}
	c.BrowserResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		c.activation.networkBlocked.Store(true)
		return original(ctx, network, address)
	}
	p, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || c.activationNetworkAllowed() || p.Enabled || p.Policy.Action != flowpolicy.Block || p.Destination.IsValid() {
		t.Fatal("stopped while resolving", err, p.Policy.Action)
	}
}

func TestLateOwnerConnectionCannotSurviveDisableEnable(t *testing.T) {
	c := New(t.Context())
	defer c.Close()
	epoch := c.activation.stopEpoch.Load()
	live, peer := net.Pipe()
	defer peer.Close()
	if got, err := c.finishOwnerOpen(epoch, live, nil); got != live || err != nil {
		t.Fatal("active listener rejected")
	}
	c.activation.stopEpoch.Add(1)
	if got, err := c.finishOwnerOpen(epoch, live, nil); got != nil || err != errOwnerInactive {
		t.Fatal("previous session connection accepted")
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil && err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("late connection was not closed", err)
	}
}
