package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/ipc"
	clientservice "github.com/buzzmean/veliq/services/client-service"
)

func lifeState(t *testing.T, h *routingHost, method, expected string) routingState {
	t.Helper()
	var raw json.RawMessage
	if method == "resume" {
		s, err := h.request("lifecycle.status", nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ = json.Marshal(map[string]string{"operation": s.Operation})
	}
	v, err := h.handle(context.Background(), "lifecycle."+method, raw)
	if err != nil || v.(routingState).State != expected || v.(routingState).Operation == "" {
		t.Fatalf("%s: %+v %v, want %s", method, v, err, expected)
	}
	return v.(routingState)
}

func TestUserStopPersistsAcrossHostAndUpdate(t *testing.T) {
	for _, club := range []bool{false, true} {
		t.Run(fmt.Sprintf("club=%v", club), func(t *testing.T) {
			choice := fixtureChoice(t)
			var starts, closes, cleanups atomic.Int32
			boot := func() *routingHost {
				h := &routingHost{choice: choice, cleanup: func() error { cleanups.Add(1); return nil }, start: func() (*serviceRun, error) {
					starts.Add(1)
					c := clientservice.New(context.Background())
					c.Demo = true
					if err := c.SetCustomPath(filepath.Join(choice.dir, "profiles.json")); err != nil {
						c.Close()
						return nil, err
					}
					if err := c.ConfigureClub(clientservice.Manifest{ClubImage: club}); err != nil {
						c.Close()
						return nil, err
					}
					return &serviceRun{handle: c.HandleOwnerIPC, interrupt: c.PrepareShutdown, close: func() error { closes.Add(1); c.Close(); return c.VerifyStopped() }}, nil
				}}
				h.boot()
				return h
			}
			h := boot()
			initial := lifeState(t, h, "status", routingFirst)
			if starts.Load() != 0 {
				t.Fatal("no prior consent")
			}
			lifeState(t, h, "resume", routingStarting)
			h.change.Wait()
			lifeState(t, h, "status", routingRunning)
			if club {
				if _, err := h.handle(context.Background(), "settings.set", nil); err == nil || err.Error() != "CLUB_ADMIN_MANAGED" {
					t.Fatal("club settings changed")
				}
			}
			op := lifeState(t, h, "stop", routingStopping)
			h.change.Wait()
			if got := lifeState(t, h, "status", routingOff); got.Operation != op.Operation {
				t.Fatal("lost completion")
			}
			if got := lifeState(t, h, "stop", routingOff); got.Operation == op.Operation || closes.Load() != 1 {
				t.Fatal("repeat must revoke old consent without another stop")
			}
			if err := h.close(); err != nil {
				t.Fatal(err)
			}
			h = boot()
			lifeState(t, h, "status", routingOff)
			if starts.Load() != 1 || closes.Load() != 1 || cleanups.Load() != 3 {
				t.Fatal("workers started during disabled boot")
			}
			for k := 0; k < 32; k++ {
				v, err := h.handle(context.Background(), "status", nil)
				s := v.(clientservice.Snapshot)
				if err != nil || s.CapturePermitted || s.Optimizing || s.Connected || s.CaptureActive || s.ServicePID == 0 || s.Lifecycle != routingOff {
					t.Fatal("watchdog sees active controller")
				}
			}
			for _, method := range []string{"optimize", "settings.set", "browser.native.enable", "update.install", "activation.set", "emergency.finish"} {
				if _, err := h.handle(context.Background(), method, json.RawMessage("{}")); !errors.Is(err, errRoutingOff) {
					t.Fatal(method, err)
				}
			}
			stale, _ := json.Marshal(map[string]string{"operation": initial.Operation})
			if _, err := h.handle(context.Background(), "lifecycle.resume", stale); !errors.Is(err, errStaleOperation) {
				t.Fatal("previous session resumed routing")
			}
			lifeState(t, h, "resume", routingStarting)
			h.change.Wait()
			lifeState(t, h, "status", routingRunning)
			if starts.Load() != 2 {
				t.Fatal("manual start ignored")
			}
			checkChoice(t, choice, choiceEnabled, "")
			if club {
				if _, err := h.handle(context.Background(), "optimize", nil); err == nil || err.Error() != "CLUB_ADMIN_MANAGED" {
					t.Fatal("club mutations unlocked")
				}
			}
			if err := h.close(); err != nil {
				t.Fatal(err)
			}
			h = boot()
			defer h.close()
			lifeState(t, h, "status", routingRunning)
			if starts.Load() != 3 {
				t.Fatal("explicitly enabled host failed to resume")
			}
		})
	}
}

func TestRoutingStateIPCAuthenticatedBoundedAndReplayProtected(t *testing.T) {
	const token = "test-token-for-local-pipe-fixture-1234567"
	h := &routingHost{choice: fixtureChoice(t), cleanup: func() error { return nil }}
	h.boot()
	server, err := ipc.New(token, h.handle)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	q := ipc.Request{Version: ipc.Version, SentAt: now, Method: "lifecycle.resume", ID: "one"}
	if r := server.Execute(context.Background(), q, now); r.OK || r.Code != "unauthorized" {
		t.Fatal("unauthenticated request accepted")
	}
	q.Token = token
	q.Payload = json.RawMessage(`{"automatic":true}`)
	if r := server.Execute(context.Background(), q, now); r.OK {
		t.Fatal("caller supplied routing settings")
	}
	q.Payload = nil
	if r := server.Execute(context.Background(), q, now); r.OK || r.Code != "replay_or_capacity" {
		t.Fatal("replay", r.Code)
	}
	for i, raw := range []string{"null", "{}", `{"operation":"stale"}`, `{"operation":"x","settings":{}}`} {
		q.Payload = json.RawMessage(raw)
		q.ID = fmt.Sprintf("try-%d", i)
		if r := server.Execute(context.Background(), q, now); r.OK {
			t.Error("bad resume accepted")
		}
	}
	lifeState(t, h, "status", routingFirst)
}

func TestStopNeverRacesAnAcceptedMutationOrReportsEarlySuccess(t *testing.T) {
	in, finish, interrupted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var closes atomic.Int32
	h := &routingHost{status: routingState{State: routingRunning, Operation: "previous"}, choice: fixtureChoice(t), run: &serviceRun{
		handle:    func(context.Context, string, json.RawMessage) (any, error) { close(in); <-finish; return nil, nil },
		interrupt: func() { close(interrupted) }, close: func() error { closes.Add(1); return nil },
	}}
	go func() { _, _ = h.handle(context.Background(), "pending", nil) }()
	<-in
	op := lifeState(t, h, "stop", routingStopping)
	select {
	case <-interrupted:
	case <-time.After(5 * time.Second):
		t.Fatal("lost interrupt")
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, method := range []string{"stop", "resume", "status"} {
				var raw json.RawMessage
				if method == "resume" {
					raw, _ = json.Marshal(map[string]string{"operation": op.Operation})
				}
				v, err := h.handle(context.Background(), "lifecycle."+method, raw)
				if err != nil || v.(routingState).State != routingStopping || v.(routingState).Operation != op.Operation {
					t.Error(method, v, err)
				}
			}
		}()
	}
	wg.Wait()
	if closes.Load() != 0 {
		t.Fatal("closed under a live mutation")
	}
	close(finish)
	h.change.Wait()
	lifeState(t, h, "status", routingOff)
	if closes.Load() != 1 {
		t.Fatal("workers closed more than once")
	}
}

func TestStopDoesNotHideCleanupOrPersistenceFailure(t *testing.T) {
	for _, r := range []struct {
		name, problem string
		err           error
	}{
		{"space", choiceSpace, syscall.ENOSPC}, {"denied", choiceAccess, os.ErrPermission}, {"conflict", choiceConflict, errChoiceConflict}, {"other", choiceUnverified, errors.New("fixture")},
	} {
		t.Run(r.name, func(t *testing.T) {
			var closed, interrupted int
			fail := true
			h := &routingHost{choice: fixtureChoice(t), status: routingState{State: routingRunning, Operation: "active"}, cleanup: func() error { return nil }, run: &serviceRun{
				interrupt: func() { interrupted++ }, close: func() error {
					closed++
					if fail {
						return errors.New("unavailable")
					}
					return nil
				},
			}}
			if err := h.choice.set(true); err != nil {
				t.Fatal(err)
			}
			h.choice.write = func(p, s string, on bool) error {
				if interrupted == 0 {
					t.Error("I/O before interrupt")
				}
				if p == h.choice.paths()[0] {
					return r.err
				}
				return storeChoice(p, s, on)
			}
			lifeState(t, h, "stop", routingStopping)
			h.change.Wait()
			s := lifeState(t, h, "status", routingPending)
			if s.SaveError != r.problem || len(s.Recovery) == 0 || closed != 1 {
				t.Fatal("lost simultaneous failures", s)
			}
			lifeState(t, h, "resume", routingPending)
			fail = false
			lifeState(t, h, "stop", routingStopping)
			h.change.Wait()
			s = lifeState(t, h, "status", routingSaveFailed)
			if s.SaveError != r.problem || len(s.Recovery) != 0 || closed != 2 {
				t.Fatal("wrong failure after cleanup", s)
			}
			h.choice.write = nil
			lifeState(t, h, "stop", routingStopping)
			h.change.Wait()
			lifeState(t, h, "status", routingOff)
			if closed != 2 {
				t.Fatal("successful closure repeated")
			}
		})
	}
}

func TestResumeFailureRestoresOffMarker(t *testing.T) {
	h := &routingHost{choice: fixtureChoice(t), cleanup: func() error { return nil }, start: func() (*serviceRun, error) { return nil, errors.New("backend unavailable") }}
	if err := h.choice.set(false); err != nil {
		t.Fatal(err)
	}
	h.boot()
	lifeState(t, h, "resume", routingStarting)
	h.change.Wait()
	lifeState(t, h, "status", routingStartFailed)
	checkChoice(t, h.choice, choiceDisabled, "")
}

func TestSetupAndUIRejectChangedIdleChoice(t *testing.T) {
	for _, first := range []bool{false, true} {
		choice := fixtureChoice(t)
		if !first {
			if err := choice.set(false); err != nil {
				t.Fatal(err)
			}
		}
		h := &routingHost{choice: choice, cleanup: func() error { return nil }}
		h.boot()
		status := func() clientservice.Snapshot {
			v, err := h.handle(context.Background(), "status", nil)
			if err != nil {
				t.Fatal(err)
			}
			return v.(clientservice.Snapshot)
		}
		s := status()
		if first && (s.Lifecycle != routingFirst || s.ConnectionReason != "AWAITING_ENABLE") ||
			!first && (s.Lifecycle != routingOff || s.ConnectionReason != "USER_DISABLED") {
			t.Fatal("incorrect idle reason")
		}
		if first {
			if err := choice.set(false); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(choice.paths()[1]); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if after := status(); after.Lifecycle != routingSaveFailed || after.ConnectionReason == "USER_DISABLED" || after.CaptureActive {
				t.Fatal("setup accepted changed routing choice")
			}
			lifeState(t, h, "status", routingSaveFailed)
		}
		lifeState(t, h, "stop", routingStopping)
		h.change.Wait()
		lifeState(t, h, "status", routingOff)
	}
}
