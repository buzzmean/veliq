package controlplane

import (
	"context"
	"errors"
	"strings"
	"time"
)

const (
	contactQueueSize   = 128
	contactHistoryMax  = 100000
	contactRetention   = 7 * 24 * time.Hour
	contactMinInterval = 30 * time.Second
	contactDBTimeout   = 500 * time.Millisecond
)

type clientContact struct {
	ObservedAt time.Time
	DeviceID   string
	Kind       string
	Version    string
	Status     int
	DurationMS int
}

type contactWriter interface {
	writeContact(context.Context, clientContact) error
	pruneContacts(context.Context, time.Time) error
}

type contactJournal struct {
	queue chan clientContact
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
				_ = writer.writeContact(dbCtx, contact)
				cancel()
			default:
			}
		}
	}
}

func (s *Store) writeContact(ctx context.Context, contact clientContact) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize only journal writers across replicas; never lock operational tables.
	var locked bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(724220)").Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return errors.New("contact journal busy")
	}
	var id *int64
	err = tx.QueryRow(ctx, `WITH inserted AS (
		INSERT INTO client_contact_history(observed_at,device_id,contact_type,client_version,http_status,duration_ms)
		SELECT $1,$2,$3,NULLIF($4,''),$5,$6
		WHERE NOT EXISTS (SELECT 1 FROM client_contact_history
			WHERE device_id=$2 AND contact_type=$3 AND observed_at >= $7)
		RETURNING id
	) SELECT max(id) FROM inserted`, contact.ObservedAt, contact.DeviceID, contact.Kind, contact.Version,
		contact.Status, contact.DurationMS, contact.ObservedAt.Add(-contactMinInterval)).Scan(&id)
	if err != nil || id == nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM client_contact_history WHERE id <= $1", *id-contactHistoryMax); err != nil {
		return err
	}
	return tx.Commit(ctx)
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
	if started.IsZero() {
		return
	}
	a.contactJournal.tryEnqueue(clientContact{ObservedAt: started.UTC(), DeviceID: deviceID, Kind: kind,
		Version: contactVersion(version), Status: status, DurationMS: int(time.Since(started).Milliseconds())})
}
