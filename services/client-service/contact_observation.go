package clientservice

import (
	"context"
	"log/slog"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
)

var metadataServiceStartedMS = time.Now().UTC().UnixMilli()

type observedDeviceMetadataSource interface {
	ProbeDeviceMetadata(context.Context) (supported, available bool, class string, err error)
	SendObservedDeviceMetadata(context.Context, deviceinfo.Details, deviceinfo.Observation) (available, failureRecorded bool, err error)
}

// State belongs to this metadata worker and is never carried to another device
// identity. Its single pending record survives normal POST failures, not shutdown.
type metadataObservationState struct {
	available bool
	pending   deviceinfo.Observation
}

func (s *metadataObservationState) remember(class string, now time.Time) bool {
	s.expire(now)
	if s.pending.Failure != "" || class == "" {
		return false
	}
	s.pending = deviceinfo.Observation{StartedMS: metadataServiceStartedMS, Failure: class, FailureMS: now.UnixMilli()}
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
	}
	return supported, err
}
