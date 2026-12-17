package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/ipc"
)

func TestCancelStartWhilePending(t *testing.T) {
	for _, stage := range []string{"cleanup", "starting", "failed"} {
		t.Run(stage, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var cleanups, starts, closures, interrupts atomic.Int32
			h := &routingHost{choice: fixtureChoice(t), cleanup: func() error {
				if cleanups.Add(1) == 2 && stage == "cleanup" {
					close(entered)
					<-release
				}
				return nil
			}, start: func() (*serviceRun, error) {
				starts.Add(1)
				if stage != "cleanup" {
					close(entered)
					<-release
				}
				if stage == "failed" {
					return nil, errors.New("fixture")
				}
				return &serviceRun{begin: func() { t.Error("cancelled startup admitted") }, interrupt: func() { interrupts.Add(1) }, close: func() error { closures.Add(1); return nil }}, nil
			}}
			h.boot()
			lifeState(t, h, "resume", routingStarting)
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("not scheduled")
			}
			op := lifeState(t, h, "stop", routingStopping)
			if lifeState(t, h, "stop", routingStopping).Operation != op.Operation {
				t.Error("stop duplicated")
			}
			close(release)
			h.change.Wait()
			status := lifeState(t, h, "status", routingOff)
			if status.Operation != op.Operation {
				t.Error("old start replaced stop")
			}
			checkChoice(t, h.choice, choiceDisabled, "")
			if stage == "cleanup" && starts.Load() != 0 || stage == "starting" && (closures.Load() != 1 || interrupts.Load() != 1) {
				t.Error("generation not closed")
			}
			h.boot()
			lifeState(t, h, "status", routingOff)
		})
	}
}

func TestStopLostIPCReplyDoesNotRestart(t *testing.T) {
	choice := fixtureChoice(t)
	if err := choice.set(true); err != nil {
		t.Fatal(err)
	}
	var starts, closes atomic.Int32
	h := &routingHost{choice: choice, cleanup: func() error { return nil }, start: func() (*serviceRun, error) {
		starts.Add(1)
		return &serviceRun{interrupt: func() {}, close: func() error { closes.Add(1); return nil }}, nil
	}}
	h.boot()
	const token = "test-token-for-lost-reply-fixture-1234567"
	s, err := ipc.New(token, h.handle)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	q := ipc.Request{Version: ipc.Version, SentAt: now, Method: "lifecycle.stop", Token: token, ID: "stop"}
	ctx, cancel := context.WithCancel(context.Background())
	// No reply can reach the caller. Only reads will follow.
	_ = s.Execute(ctx, q, now)
	cancel()
	h.change.Wait()
	for i := 0; i < 20; i++ {
		lifeState(t, h, "status", routingOff)
	}
	if starts.Load() != 1 || closes.Load() != 1 {
		t.Fatal("lost reply changed outcome")
	}
	if err := os.Remove(choice.paths()[1]); err != nil {
		t.Fatal(err)
	}
	if lifeState(t, h, "status", routingSaveFailed).SaveError != choiceUnverified {
		t.Fatal("stale confirmation")
	}
	checkChoice(t, choice, choiceMissing, choiceUnverified)
	lifeState(t, h, "stop", routingStopping)
	h.change.Wait()
	lifeState(t, h, "status", routingOff)
	checkChoice(t, h.choice, choiceDisabled, "")
}
func TestCleanupFailureOnBootLeavesLocalRecoveryAvailable(t *testing.T) {
	c := fixtureChoice(t)
	if err := c.set(true); err != nil {
		t.Fatal(err)
	}
	fail := true
	h := &routingHost{choice: c, cleanup: func() error {
		if fail {
			return errors.New("detail must not cross IPC")
		}
		return nil
	}, start: func() (*serviceRun, error) {
		t.Error("started without permission")
		return nil, errors.New("unexpected")
	}}
	h.boot()
	s := lifeState(t, h, "status", routingPending)
	if len(s.Recovery) != 1 || s.Recovery[0] != "UNCONFIRMED" {
		t.Fatal("unsafe issue", s)
	}
	lifeState(t, h, "resume", routingPending)
	fail = false
	lifeState(t, h, "stop", routingStopping)
	h.change.Wait()
	lifeState(t, h, "status", routingOff)
	checkChoice(t, c, choiceDisabled, "")
}
func TestResumeChecksOperationNotJustIPCReplayID(t *testing.T) {
	h := &routingHost{choice: fixtureChoice(t), cleanup: func() error { return nil }}
	h.boot()
	v := lifeState(t, h, "status", routingFirst)
	lifeState(t, h, "stop", routingStopping)
	h.change.Wait()
	raw, _ := json.Marshal(map[string]string{"operation": v.Operation})
	if _, err := h.request("lifecycle.resume", raw); !errors.Is(err, errStaleOperation) {
		t.Fatal("late consent started a new generation")
	}
	lifeState(t, h, "status", routingOff)
}

func TestStopWhileAlreadyOffInvalidatesDelayedEnable(t *testing.T) {
	choice := fixtureChoice(t)
	if err := choice.set(false); err != nil {
		t.Fatal(err)
	}
	var starts, cleanups atomic.Int32
	h := &routingHost{choice: choice, cleanup: func() error { cleanups.Add(1); return nil }, start: func() (*serviceRun, error) {
		starts.Add(1)
		return &serviceRun{interrupt: func() {}, close: func() error { return nil }}, nil
	}}
	h.boot()
	// One window displays OFF. Another exits explicitly before the first
	// click reaches the pipe. A new stop must revoke that earlier consent.
	prior := lifeState(t, h, "status", routingOff)
	next := lifeState(t, h, "stop", routingOff)
	stale, _ := json.Marshal(map[string]string{"operation": prior.Operation})
	_, err := h.request("lifecycle.resume", stale)
	h.change.Wait()
	if !errors.Is(err, errStaleOperation) || starts.Load() != 0 || cleanups.Load() != 1 || prior.Operation == next.Operation {
		t.Fatal("previous window could still enable after exit")
	}
	checkChoice(t, choice, choiceDisabled, "")
	if lifeState(t, h, "status", routingOff).Operation != next.Operation {
		t.Fatal("read changed permission")
	}
}
