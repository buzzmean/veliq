package controlplane

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
)

const (
	contactQueueSize   = 128
	contactHistoryMax  = 100000
	contactRetention   = 7 * 24 * time.Hour
	contactMinInterval = 30 * time.Second
	contactDBTimeout   = 500 * time.Millisecond
)

type clientContact struct {
	ObservedAt  time.Time
	DeviceID    string
	Kind        string
	Version     string
	Status      int
	DurationMS  int
	Observation deviceinfo.Observation
}

type contactWriter interface {
	saveContact(context.Context, clientContact) (bool, error)
	pruneContacts(context.Context, time.Time) error
}

type contactJournal struct {
	queue chan clientContact
	ackMu sync.RWMutex
	acks  map[contactReceipt]struct{}
}

type contactReceipt struct {
	device      string
	observation deviceinfo.Observation
}

func (j *contactJournal) hasReceipt(device string, o deviceinfo.Observation) bool {
	if o.Failure == "" {
		return false
	}
	j.ackMu.RLock()
	defer j.ackMu.RUnlock()
	_, ok := j.acks[contactReceipt{device, o}]
	return ok
}

func (j *contactJournal) rememberReceipt(device string, o deviceinfo.Observation) {
	j.ackMu.Lock()
	defer j.ackMu.Unlock()
	if len(j.acks) >= 4096 || j.acks == nil {
		j.acks = make(map[contactReceipt]struct{})
	}
	j.acks[contactReceipt{device, o}] = struct{}{}
}

func (j *contactJournal) tryEnqueue(contact clientContact) bool {
	if j == nil {
		return false
	}
	select {
	case j.queue <- contact:
		return true
	default:
		return false
	}
}

func contactVersion(version string) string {
	// Keep only release identifiers, not arbitrary strings supplied by a device.
	if len(version) > 32 {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(version, "-dev"), ".")
	if len(parts) != 3 {
		return ""
	}
	for _, part := range parts {
		if part == "" || strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return ""
		}
	}
	return version
}

func (j *contactJournal) run(ctx context.Context, writer contactWriter) {
	cleanup := time.NewTicker(time.Minute)
	defer cleanup.Stop()
	// At most 4 insert attempts/s per process, with bounded memory and DB time.
	rate := time.NewTicker(250 * time.Millisecond)
	defer rate.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case now := <-cleanup.C:
			dbCtx, cancel := context.WithTimeout(ctx, contactDBTimeout)
			_ = writer.pruneContacts(dbCtx, now.UTC().Add(-contactRetention))
			cancel()
		case <-rate.C:
			select {
			case contact := <-j.queue:
				dbCtx, cancel := context.WithTimeout(ctx, contactDBTimeout)
				ack, err := writer.saveContact(dbCtx, contact)
				cancel()
				if err == nil && ack {
					j.rememberReceipt(contact.DeviceID, contact.Observation)
				}
			default:
			}
		}
	}
}

func (s *Store) saveContact(ctx context.Context, contact clientContact) (bool, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// Serialize only journal writers across replicas; never lock operational tables.
	var locked bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(724220)").Scan(&locked); err != nil {
		return false, err
	}
	if !locked {
		return false, errors.New("contact journal busy")
	}
	var start, failureAt *time.Time
	var failure string
	var alreadyStored bool
	o := contact.Observation
	if o.StartedMS > 0 {
		t := time.UnixMilli(o.StartedMS).UTC()
		start = &t
		if o.Failure != "" {
			event := time.UnixMilli(o.FailureMS).UTC()
			err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM client_contact_history
				WHERE device_id=$1 AND initial_api_failure_at=$2 AND service_started_at=$3 AND initial_api_failure=$4)`,
				contact.DeviceID, event, t, o.Failure).Scan(&alreadyStored)
			if err != nil {
				return false, err
			}
			if !alreadyStored {
				failureAt, failure = &event, o.Failure
			}
		}
	}
	var id *int64
	err = tx.QueryRow(ctx, `WITH inserted AS (
		INSERT INTO client_contact_history(observed_at,device_id,contact_type,client_version,http_status,duration_ms,
			service_started_at,initial_api_failure,initial_api_failure_at)
		SELECT $1,$2,$3,NULLIF($4,''),$5,$6,$8,NULLIF($9,''),$10
		WHERE NOT EXISTS (SELECT 1 FROM client_contact_history
			WHERE device_id=$2 AND contact_type=$3 AND observed_at >= $7)
		RETURNING id
	) SELECT max(id) FROM inserted`, contact.ObservedAt, contact.DeviceID, contact.Kind, contact.Version,
		contact.Status, contact.DurationMS, contact.ObservedAt.Add(-contactMinInterval), start, failure, failureAt).Scan(&id)
	if err != nil {
		return false, err
	}
	if id == nil {
		return alreadyStored, nil
	}
	if _, err := tx.Exec(ctx, "DELETE FROM client_contact_history WHERE id <= $1", *id-contactHistoryMax); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return alreadyStored || failure != "", nil
}

func (s *Store) pruneContacts(ctx context.Context, cutoff time.Time) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM client_contact_history WHERE id IN (
		SELECT id FROM client_contact_history WHERE observed_at < $1 ORDER BY observed_at,id LIMIT 1000
	)`, cutoff)
	return err
}

// StartContactObservability must be called before serving. Schema installation is
// deliberately separate; missing/unavailable telemetry never prevents API startup.
func (a *API) StartContactObservability(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, contactDBTimeout)
	defer cancel()
	var available bool
	if err := a.Store.DB.QueryRow(probeCtx, "SELECT to_regclass('client_contact_history') IS NOT NULL").Scan(&available); err != nil || !available {
		return false
	}
	a.contactJournal = &contactJournal{queue: make(chan clientContact, contactQueueSize)}
	go a.contactJournal.run(ctx, a.Store)
	return true
}

func (a *API) contactStart() time.Time {
	if a.contactJournal == nil {
		return time.Time{}
	}
	return time.Now()
}

func (a *API) observeContact(started time.Time, deviceID, kind, version string, status int) {
	a.observeContactWithDetails(started, deviceID, kind, version, status, deviceinfo.Observation{})
}

func (a *API) observeContactWithDetails(started time.Time, deviceID, kind, version string, status int, o deviceinfo.Observation) {
	if started.IsZero() || len(deviceID) != 32 {
		return
	}
	var id [16]byte
	if _, err := hex.Decode(id[:], []byte(deviceID)); err != nil {
		return
	}
	a.contactJournal.tryEnqueue(clientContact{ObservedAt: started.UTC(), DeviceID: deviceID, Kind: kind,
		Version: contactVersion(version), Status: status, DurationMS: int(time.Since(started).Milliseconds()), Observation: o})
}
