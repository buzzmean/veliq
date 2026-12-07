package clientservice

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
)

var metadataServiceStartedMS = time.Now().UTC().UnixMilli()
var metadataLogBusy atomic.Bool

type observedDeviceMetadataSource interface {
	ProbeDeviceMetadata(context.Context) (supported, available bool, class string, err error)
	SendObservedDeviceMetadata(context.Context, deviceinfo.Details, deviceinfo.Observation) (available, failureRecorded bool, err error)
}

// State belongs to this metadata worker and is never carried to another device
// identity. Its single pending record survives normal POST failures, not shutdown.
type metadataObservationState struct {
	available      bool
	pending        deviceinfo.Observation
	stateDirectory string
}

func (s *metadataObservationState) remember(class string, now time.Time) bool {
	s.expire(now)
	if s.pending.Failure != "" || class == "" {
		return false
	}
	o := deviceinfo.Observation{StartedMS: metadataServiceStartedMS, Failure: class, FailureMS: now.UnixMilli()}
	if !o.Valid(now) {
		return false
	}
	s.pending = o
	return true
}

func (s *metadataObservationState) expire(now time.Time) {
	if s.pending.Failure != "" && s.pending.FailureMS < now.Add(-deviceinfo.ObservationMaxAge).UnixMilli() {
		s.pending = deviceinfo.Observation{}
	}
}

func (s *metadataObservationState) send(ctx context.Context, cp observedDeviceMetadataSource, details deviceinfo.Details, now time.Time) error {
	s.expire(now)
	var payload deviceinfo.Observation
	if s.available {
		payload = s.pending
		payload.StartedMS = metadataServiceStartedMS
	}
	available, recorded, err := cp.SendObservedDeviceMetadata(ctx, details, payload)
	if err == nil {
		s.available = available
		if available && recorded && payload.Failure != "" {
			s.pending = deviceinfo.Observation{}
		}
	}
	return err
}

func (s *metadataObservationState) probe(ctx context.Context, cp observedDeviceMetadataSource) (bool, error) {
	supported, available, class, err := cp.ProbeDeviceMetadata(ctx)
	s.available = available
	now := time.Now().UTC()
	if !supported && s.remember(class, now) {
		slog.Warn("Initial metadata API check failed", "event", "METADATA_INITIAL_API_FAILURE", "class", class, "observed_at", now)
		if stateDir := s.stateDirectory; stateDir != "" && metadataLogBusy.CompareAndSwap(false, true) {
			go func(o deviceinfo.Observation) {
				defer metadataLogBusy.Store(false)
				if err := writeMetadataFailure(stateDir, o); err != nil {
					slog.Warn("Initial metadata API failure journal unavailable", "event", "METADATA_FAILURE_JOURNAL_UNAVAILABLE")
				}
			}(s.pending)
		}
	}
	return supported, err
}

// The service owns stateDirectory. Keep one bounded record, not an unbounded
// stream. It is not reloaded for delivery; a new identity cannot inherit it.
func writeMetadataFailure(stateDirectory string, o deviceinfo.Observation) error {
	file, err := os.CreateTemp(stateDirectory, ".metadata-failure-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(o)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), filepath.Join(stateDirectory, "metadata-api-last-failure.json"))
}
