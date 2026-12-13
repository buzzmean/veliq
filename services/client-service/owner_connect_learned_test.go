package clientservice

import (
	"context"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestPauseLearnedOwnerConnect(t *testing.T) {
	for _, exe := range []string{"pwsh.exe", "powershell.exe", "other.exe"} {
		t.Run(exe, func(t *testing.T) {
			c, id, q := compatConnectFixture(t)
			id.Path = "C:/fixture/" + exe
			q.Owner.Exe = id.Path
			now := time.Now()
			c.network.Store(&wp.NetworkContext{Fingerprint: "net", ObservedAt: now})
			p, ok := c.automaticProfile(id)
			if !ok {
				t.Fatal("no profile")
			}
			plan, err := c.authorityPlanForOwner(context.Background(), id, q)
			if err != nil || plan.Policy.Action != flowpolicy.Direct {
				t.Fatal("baseline", plan.Policy, err)
			}
			key := c.learnKey(p, "net", "tcp", q.Host, 443)
			r := flowpolicy.Result{Action: flowpolicy.Direct, Source: "verified_trial", Fallback: flowpolicy.FailOpen}
			if err := c.AutoLearned.Record(flowpolicy.Learned{Key: key, Result: r, Success: true, Score: 1, Observed: now, Expires: now.Add(time.Minute)}, now); err != nil {
				t.Fatal(err)
			}
			plan, err = c.authorityPlanForOwner(context.Background(), id, q)
			if err != nil || plan.Policy.Action != flowpolicy.Direct || plan.Policy.Source != "learned" {
				t.Errorf("after learning: %v %v", plan.Policy, err)
			}
			raw := c.Classify(id, wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: plan.Destination})
			if !raw.Block {
				t.Fatal("capture guard changed")
			}
			protected := q
			protected.Host = "chatgpt.com"
			if actual, e := c.authorityPlanForOwner(context.Background(), id, protected); e != nil || actual.Policy.Action != flowpolicy.RelayRequired {
				t.Fatal("protected route", actual.Policy, e)
			}
			q.Owner.Birth++
			if plan, err := c.authorityPlanForOwner(context.Background(), id, q); err == nil && plan.Policy.Action != flowpolicy.Block {
				t.Fatal("changed owner")
			}
		})
	}
}
