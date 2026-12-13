package clientservice

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
)

type observationSource struct {
	last           deviceinfo.Observation
	available, ack bool
	err            error
}

func (*observationSource) ProbeDeviceMetadata(context.Context) (bool, bool, string, error) {
	return false, false, "tls", errors.New("mock")
}

func (s *observationSource) SendObservedDeviceMetadata(_ context.Context, _ deviceinfo.Details, o deviceinfo.Observation) (bool, bool, error) {
	s.last = o
	return s.available, s.ack, s.err
}

func TestMetadataObservationAcknowledgementAndStableStart(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	var s metadataObservationState
	if !s.remember("dns", now) || s.remember("tls", now) {
		t.Fatal("first failure not latched")
	}
	f := &observationSource{available: true}
	d := deviceinfo.Details{ComputerName: "PC", Version: "0.3.875"}
	if err := s.send(ctx, f, d, now); err != nil || f.last.StartedMS != 0 {
		t.Fatal("observation sent without prior capability")
	}
	f.err = errors.New("mock")
	if err := s.send(ctx, f, d, now); err == nil || f.last.Failure != "dns" || s.pending.Failure != "dns" {
		t.Fatal("unsuccessful post lost pending failure")
	}
	f.err = nil
	if err := s.send(ctx, f, d, now); err != nil || s.pending.Failure != "dns" {
		t.Fatal("successful but unacknowledged post lost failure")
	}
	f.ack = true
	if err := s.send(ctx, f, d, now); err != nil || s.pending.Failure != "" || f.last.StartedMS != metadataServiceStartedMS {
		t.Fatal("durable acknowledgement did not clear pending failure")
	}
	if err := s.send(ctx, f, d, now); err != nil || f.last.Failure != "" || f.last.StartedMS != metadataServiceStartedMS {
		t.Fatal("process start was not stable after acknowledgement")
	}
}

func TestMetadataFailureJournalKeepsOnlyLastBoundedRecord(t *testing.T) {
	dir := t.TempDir()
	o := deviceinfo.Observation{StartedMS: 1, Failure: "dns", FailureMS: 2}
	if err := writeMetadataFailure(dir, o); err != nil {
		t.Fatal(err)
	}
	o.Failure = "tcp"
	if err := writeMetadataFailure(dir, o); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unbounded files: %v %v", entries, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "metadata-api-last-failure.json"))
	var got deviceinfo.Observation
	if err != nil || len(raw) > 128 || json.Unmarshal(raw, &got) != nil || got != o {
		t.Fatalf("unexpected journal contents: %q, %v", raw, err)
	}
}
