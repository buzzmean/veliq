package controlplane

import (
	"context"
	"testing"
	"time"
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
