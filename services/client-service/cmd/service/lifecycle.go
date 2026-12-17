package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"

	"github.com/buzzmean/veliq/core/ipc"
	"github.com/buzzmean/veliq/core/security"
	clientservice "github.com/buzzmean/veliq/services/client-service"
)

// The authenticated local pipe stays alive when the network controller is
// gone. No change to SCM, the pipe ACL or club administration is required.
type serviceRun struct {
	begin     func()
	handle    ipc.Handler
	observe   func(error)
	interrupt func()
	close     func() error
}

type routingState struct {
	State     string   `json:"state"`
	Operation string   `json:"operation"`
	SaveError string   `json:"save_error,omitempty"`
	Recovery  []string `json:"recovery,omitempty"`
}

const (
	routingRunning     = "ENABLED"
	routingStarting    = "STARTING"
	routingStopping    = "STOPPING"
	routingOff         = "OFF"
	routingFirst       = "AWAITING_ENABLE"
	routingPending     = "CLEANUP_FAILED"
	routingSaveFailed  = "SAVE_FAILED"
	routingStartFailed = "START_FAILED"
)

type routingHost struct {
	mu      sync.Mutex
	status  routingState
	run     *serviceRun
	start   func() (*serviceRun, error)
	cleanup func() error
	choice  routingChoice
	calls   sync.WaitGroup
	change  sync.WaitGroup
}

var errRoutingOff = errors.New("ROUTING_STOPPED_BY_USER")
var errStaleOperation = errors.New("ROUTING_STATE_CHANGED")

func inactiveState(state, operation string, saveErr, cleanupErr error) routingState {
	s := routingState{State: state, Operation: operation, SaveError: choiceProblem(saveErr)}
	if saveErr != nil {
		s.State = routingSaveFailed
	}
	if cleanupErr != nil {
		s.State = routingPending
		s.Recovery = clientservice.RecoveryIssues(cleanupErr)
	}
	return s
}

// boot runs before accepting IPC. The controller does not exist until the
// protected records and cleanup agree. A damaged installation can still
// service an authenticated local recovery request.
func (h *routingHost) boot() {
	op := rand.Text()
	v, err := h.choice.read()
	cleanupErr := h.cleanup()
	if v == choiceEnabled && err == nil && cleanupErr == nil {
		h.status = routingState{State: routingStarting, Operation: op}
		h.activate(op, false)
		return
	}
	state := routingOff
	if v == choiceMissing {
		state = routingFirst
	}
	h.status = inactiveState(state, op, err, cleanupErr)
}

func (h *routingHost) publish(s routingState, r *serviceRun) {
	h.mu.Lock()
	h.status, h.run = s, r
	h.mu.Unlock()
}

// A user can cancel even during startup. Only this worker finishes a pending
// transition, so a late start cannot publish a new controller after Stop.
func (h *routingHost) activate(op string, manual bool) {
	var saveErr, cleanupErr, startErr error
	var run *serviceRun
	if manual {
		cleanupErr = h.cleanup()
		h.mu.Lock()
		stillStarting := h.status.State == routingStarting
		h.mu.Unlock()
		if stillStarting && cleanupErr == nil {
			saveErr = h.choice.set(true)
		}
	}
	h.mu.Lock()
	cancelled := h.status.State == routingStopping
	h.mu.Unlock()
	if !cancelled && saveErr == nil && cleanupErr == nil {
		run, startErr = h.start()
	}
	h.mu.Lock()
	if h.status.State == routingStopping {
		stopOp := h.status.Operation
		h.mu.Unlock()
		h.stop(stopOp, run)
		return
	}
	if startErr == nil && saveErr == nil && cleanupErr == nil && run != nil {
		if run.begin != nil {
			run.begin()
		}
		h.status, h.run = routingState{State: routingRunning, Operation: op}, run
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	// A failed manual start must not leave permission for the next reboot.
	saveErr = errors.Join(saveErr, h.choice.set(false))
	if startErr != nil {
		cleanupErr = errors.Join(cleanupErr, h.cleanup())
	}
	h.mu.Lock()
	if h.status.State == routingStopping {
		stopOp := h.status.Operation
		h.mu.Unlock()
		h.stop(stopOp, run)
		return
	}
	h.status = inactiveState(routingStartFailed, op, saveErr, cleanupErr)
	h.mu.Unlock()
}

func (h *routingHost) stop(op string, run *serviceRun) {
	// Revoke in memory before I/O, even if persistence fails. Existing IPC
	// callbacks must drain before listener, policy and driver teardown.
	if run != nil {
		run.interrupt()
	}
	saveErr := h.choice.set(false)
	var cleanupErr error
	if run != nil {
		h.calls.Wait()
		cleanupErr = run.close()
	} else {
		cleanupErr = h.cleanup()
	}
	if cleanupErr == nil {
		run = nil
	}
	h.publish(inactiveState(routingOff, op, saveErr, cleanupErr), run)
}

// Change admission and count accepted calls under the same lock. An IPC
// deadline does not cancel a stop. A status read never retries a mutation.
func (h *routingHost) request(method string, raw json.RawMessage) (routingState, error) {
	var request struct {
		Operation string `json:"operation"`
	}
	if len(raw) > 128 {
		return routingState{}, errors.New("UNEXPECTED_ROUTING_ARGUMENT")
	}
	if method == "lifecycle.resume" {
		if len(raw) == 0 || security.Parse(raw, &request) != nil || request.Operation == "" {
			return routingState{}, errStaleOperation
		}
	} else if len(raw) > 0 && !bytes.Equal(raw, []byte("null")) && !bytes.Equal(raw, []byte("{}")) {
		return routingState{}, errors.New("UNEXPECTED_ROUTING_ARGUMENT")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch method {
	case "lifecycle.stop":
		switch h.status.State {
		case routingStopping: // Join the same operation.
		case routingOff:
			// A previous OFF is no longer evidence if a record disappeared.
			if v, err := h.choice.read(); err == nil && v == choiceDisabled {
				// No network work to repeat. An explicit exit still revokes a
				// resume request delayed in another window or pipe.
				h.status.Operation = rand.Text()
				return h.status, nil
			}
			fallthrough
		default:
			starting := h.status.State == routingStarting
			op, run := rand.Text(), h.run
			h.status = routingState{State: routingStopping, Operation: op}
			if !starting {
				h.change.Add(1)
				go func() { defer h.change.Done(); h.stop(op, run) }()
			}
		}
	case "lifecycle.resume":
		if request.Operation != h.status.Operation {
			return routingState{}, errStaleOperation
		}
		switch h.status.State {
		case routingFirst, routingOff, routingStartFailed:
			op := rand.Text()
			h.status = routingState{State: routingStarting, Operation: op}
			h.change.Add(1)
			go func() { defer h.change.Done(); h.activate(op, true) }()
		}
	case "lifecycle.status":
		return h.checkedState(), nil
	}
	return h.status, nil
}

// Called with h.mu held. Both status consumers (GUI and Setup/watchdog)
// must reject a stale idle state if its evidence disappeared or changed.
func (h *routingHost) checkedState() routingState {
	want := choiceDisabled
	switch h.status.State {
	case routingFirst:
		want = choiceMissing
	case routingOff:
	default:
		return h.status
	}
	if v, err := h.choice.read(); err != nil || v != want {
		return inactiveState(h.status.State, h.status.Operation, errors.Join(err, errChoiceUnverified), nil)
	}
	return h.status
}

func (h *routingHost) handle(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case "lifecycle.status", "lifecycle.stop", "lifecycle.resume":
		return h.request(method, raw)
	}
	h.mu.Lock()
	run, state := h.run, h.status.State
	if state == routingRunning && run != nil {
		h.calls.Add(1)
		defer h.calls.Done()
		h.mu.Unlock()
		return run.handle(ctx, method, raw)
	}
	if method == "status" {
		state = h.checkedState().State
		h.mu.Unlock()
		return clientservice.InactiveSnapshot(state), nil
	}
	h.mu.Unlock()
	if state == routingStarting {
		return nil, errStarting
	}
	return nil, errRoutingOff
}

func (h *routingHost) observe(err error) {
	if err == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status.State == routingRunning && h.run != nil && h.run.observe != nil {
		h.run.observe(err)
	}
}

// ServeIPC has already stopped accepting callers and drained responses.
func (h *routingHost) close() error {
	h.change.Wait()
	if h.run == nil {
		return nil
	}
	h.run.interrupt()
	h.calls.Wait()
	return h.run.close()
}
