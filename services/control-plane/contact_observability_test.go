package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/deviceinfo"
	"github.com/buzzmean/veliq/core/security"
)

func TestContactJournalBoundedAndOffByDefault(t *testing.T) {
	a := &API{}
	a.observeContact(a.contactStart(), "device", "device_metadata", "0.3.875", 200)
	if a.contactJournal != nil || !a.contactStart().IsZero() {
		t.Fatal("disabled path initialized telemetry")
	}
	j := &contactJournal{queue: make(chan clientContact, contactQueueSize)}
	for i := 0; i < contactQueueSize; i++ {
		if !j.tryEnqueue(clientContact{}) {
			t.Fatal("queue rejected entry before reaching its bound")
		}
	}
	if j.tryEnqueue(clientContact{}) {
		t.Fatal("queue accepted an entry after reaching its bound")
	}
}

func TestContactVersionFiltersUnstructuredData(t *testing.T) {
	for in, want := range map[string]string{
		"0.3.875": "0.3.875", "0.3.0-dev": "0.3.0-dev",
		"": "", "192.0.2.1": "", "secret.3.875": "", "0.3.875-token": "",
	} {
		if got := contactVersion(in); got != want {
			t.Errorf("%q: got %q; want %q", in, got, want)
		}
	}
}

func TestContactJournalPostgresBoundsAndRetention(t *testing.T) {
	s := codeStore(t)
	ctx := context.Background()
	a := &API{Store: s}
	if a.StartContactObservability(ctx) {
		t.Fatal("opt-in schema applied by ordinary migrations")
	}
	sql, err := migrations.ReadFile("migrations/016_client_contacts.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := s.DB.Exec(ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := clientContact{ObservedAt: now.Add(-8 * 24 * time.Hour), DeviceID: "device", Kind: "device_metadata", Version: "0.3.875", Status: 200, DurationMS: 2}
	write := func(c clientContact) {
		t.Helper()
		if _, err := s.saveContact(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := s.DB.QueryRow(ctx, "SELECT count(*) FROM client_contact_history").Scan(&n); err != nil || n != want {
			t.Fatalf("got %d, want %d, err=%v", n, want, err)
		}
	}
	write(base)
	base.ObservedAt = now
	write(base)
	base.ObservedAt = now.Add(time.Second)
	write(base)
	base.Kind, base.Version, base.Status = "subscription_status", "", 503
	write(base)
	count(3)
	if err := s.pruneContacts(ctx, now.Add(-contactRetention)); err != nil {
		t.Fatal(err)
	}
	count(2)
	if _, err := s.DB.Exec(ctx, "ALTER TABLE client_contact_history ALTER COLUMN id RESTART WITH 100005"); err != nil {
		t.Fatal(err)
	}
	base.ObservedAt = now.Add(time.Minute)
	write(base)
	count(1)
	var status, duration int
	var version *string
	err = s.DB.QueryRow(ctx, "SELECT http_status,duration_ms,client_version FROM client_contact_history").Scan(&status, &duration, &version)
	if err != nil || status != 503 || duration != 2 || version != nil {
		t.Fatalf("unexpected stored contact status=%d duration=%d version=%v err=%v", status, duration, version, err)
	}
}

func TestObservedMetadataEndToEndKeepsLegacySuccessAndPersistsOneFailure(t *testing.T) {
	a, s, _ := accountAPI(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sql, err := migrations.ReadFile("migrations/016_client_contacts.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := security.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Register(ctx, Device{ID: id, Name: "Not in the history", PublicKey: base64.RawURLEncoding.EncodeToString(pub)}); err != nil {
		t.Fatal(err)
	}
	if !a.StartContactObservability(ctx) {
		t.Fatal("journal did not start")
	}
	h := httptest.NewServer(a.Handler())
	defer h.Close()
	cp := &controlclient.Client{BaseURL: h.URL, DeviceID: id, DeviceKey: key}
	details := deviceinfo.Details{ComputerName: "NotInHistory", Version: "0.3.875"}
	now := time.Now().UTC()
	o := deviceinfo.Observation{StartedMS: now.Add(-time.Hour).UnixMilli(), Failure: "tls", FailureMS: now.Add(-time.Minute).UnixMilli()}
	available, stored, err := cp.SendObservedDeviceMetadata(ctx, details, o)
	if err != nil || !available || stored {
		t.Fatalf("first contact changed: optin=%v ack=%v err=%v", available, stored, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !a.contactJournal.hasReceipt(id, o) {
		if time.Now().After(deadline) {
			t.Fatal("failure was not confirmed by the writer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	available, stored, err = cp.SendObservedDeviceMetadata(ctx, details, o)
	if err != nil || !available || !stored {
		t.Fatalf("second contact did not report durable receipt: %v %v %v", available, stored, err)
	}
	var serviceStart, failureAt time.Time
	var code string
	if err := s.DB.QueryRow(ctx, `SELECT service_started_at,initial_api_failure_at,initial_api_failure
		FROM client_contact_history WHERE device_id=$1 AND initial_api_failure IS NOT NULL`, id).Scan(&serviceStart, &failureAt, &code); err != nil {
		t.Fatal(err)
	}
	if serviceStart.UnixMilli() != o.StartedMS || failureAt.UnixMilli() != o.FailureMS || code != "tls" {
		t.Fatal("stored observation did not match the signed fields")
	}
	// A later authenticated contact can carry the same pending failure if
	// the receipt was lost; the contact persists but the failure does not duplicate.
	next := clientContact{ObservedAt: now.Add(time.Minute), DeviceID: id, Kind: "device_metadata", Version: details.Version, Status: 200, Observation: o}
	if ack, err := s.saveContact(ctx, next); err != nil || !ack {
		t.Fatalf("deduplication failed: ack=%v err=%v", ack, err)
	}
	var count int
	if err := s.DB.QueryRow(ctx, "SELECT count(*) FROM client_contact_history WHERE device_id=$1 AND initial_api_failure IS NOT NULL", id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("failure row duplicated: %d %v", count, err)
	}
}
