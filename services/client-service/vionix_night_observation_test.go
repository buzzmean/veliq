package clientservice

import (
	"encoding/json"
	"github.com/buzzmean/veliq/core/clubhealth"
	wp "github.com/buzzmean/veliq/platform/windows"
	"strings"
	"testing"
	"time"
)

// Owner-supplied times are synthetic ordering fixtures, not recovered Windows
// originals or evidence that either application crashed at these instants.
func TestVionixFourNightTemplatesDoNotConfirmApplicationFailure(t *testing.T) {
	for _, tc := range []struct{ pc, storage, crash, startup, absent string }{
		{"PC11", "05:12:50", "05:12:52", "05:12:57", "05:13:07"},
		{"PC08", "05:26:40", "05:26:43", "05:26:48", "05:26:54"},
		{"PC10", "05:27:06", "05:27:09", "05:27:15", "05:27:19"},
		{"PC09", "06:06:55", "06:06:55", "06:07:00", "06:07:06"},
	} {
		t.Run(tc.pc, func(t *testing.T) {
			msk := time.FixedZone("MSK", 3*3600)
			parse := func(clock string) time.Time {
				v, e := time.ParseInLocation("2006-01-02 15:04:05", "2026-11-30 "+clock, msk)
				if e != nil {
					t.Fatal(e)
				}
				return v.UTC()
			}
			at := parse(tc.absent)
			d := &persistentDiagnostics{base: clubhealth.Diagnostic{PC: tc.pc, Version: "0.3.812", Source: "synthetic", Session: strings.Repeat("b", 32), ServicePID: 10}}
			journal := clubhealth.Journal{Format: 1, Device: "synthetic"}
			for _, x := range []struct{ component, code, clock string }{{"STORAGE_ISCSI", "STORAGE_ERROR", tc.storage}, {"SERVICE", "VELIQ_CRASH", tc.crash}, {"WINDOWS", "STARTUP_HISTORY_LIMIT_15_MINUTES", tc.startup}} {
				e := d.event(x.component, "WINDOWS_EVENT_LOG", "observed", x.code)
				e.At = parse(x.clock)
				if !journal.Add(e, at) {
					t.Fatal("independent audit event lost")
				}
			}
			socket := clubSocketFixture("10.2.3.4:9917", 24, 100)
			var tracker clubLinkTracker
			tracker.observe(wp.ClubLinkSnapshot{Sockets: []wp.ClubLinkSocket{socket}}, nil, at.Add(-2*time.Second))
			facts := tracker.observe(wp.ClubLinkSnapshot{}, nil, at)
			if len(facts) != 1 {
				t.Fatal("single ABSENT must remain observable")
			}
			e, ok := d.clubLinkEvent(facts[0], at)
			if !ok || e.Code != "OBSERVATION_LOST" || e.State != "unknown" || !journal.Add(e, at) {
				t.Fatal("single ABSENT became application failure")
			}
			if journal.Add(e, at) {
				t.Fatal("replay duplicated observation")
			}
			raw, _ := json.Marshal(journal)
			var cold clubhealth.Journal
			if json.Unmarshal(raw, &cold) != nil || cold.Add(e, at) || len(cold.Rows) != 4 || cold.Lost != 0 {
				t.Fatal("journal replay lost audit/duplicated observation")
			}
			for _, row := range cold.Rows {
				if row.Event.Component == "LANGAME" || row.Event.State == "failed" {
					t.Fatal("ordering inferred an application crash")
				}
			}
		})
	}
}

func TestVionixTransientReplacementRestartAndSessionEnd(t *testing.T) {
	for _, kind := range []string{"transient_return", "parallel_socket", "new_peer", "observer_restart", "normal_session_end"} {
		t.Run(kind, func(t *testing.T) {
			at := time.Now().UTC()
			socket := clubSocketFixture("10.2.3.4:9917", 24, 100)
			var tracker clubLinkTracker
			snapshot := func(s ...wp.ClubLinkSocket) wp.ClubLinkSnapshot { return wp.ClubLinkSnapshot{Sockets: s} }
			tracker.observe(snapshot(socket), nil, at)
			switch kind {
			case "parallel_socket":
				if len(tracker.observe(snapshot(socket, socket), nil, at.Add(2*time.Second))) != 0 {
					t.Fatal("ephemeral socket replacement became loss")
				}
			case "new_peer":
				other := socket
				other.Peer = clubSocketFixture("10.2.3.5:9917", 24, 100).Peer
				facts := tracker.observe(snapshot(other), nil, at.Add(2*time.Second))
				if len(facts) != 1 || facts[0].link.Event != "OBSERVATION_MOVED" || len(tracker.peers) != 1 {
					t.Fatal("new endpoint called failure/restoration", facts)
				}
			case "observer_restart":
				tracker = clubLinkTracker{}
				if len(tracker.observe(snapshot(), nil, at.Add(2*time.Second))) != 0 || len(tracker.observe(snapshot(socket), nil, at.Add(4*time.Second))) != 0 {
					t.Fatal("restart invented loss or recovery")
				}
			default:
				facts := tracker.observe(snapshot(), nil, at.Add(2*time.Second))
				if len(facts) != 1 || facts[0].link.Event != "OBSERVATION_LOST" {
					t.Fatal("absence dropped")
				}
				if kind == "transient_return" {
					back := tracker.observe(snapshot(socket), nil, at.Add(4*time.Second))
					if len(back) != 1 || back[0].link.Event != "OBSERVATION_RESTORED" || back[0].link.LinkID != facts[0].link.LinkID {
						t.Fatal("positive TCP return lost")
					}
				} else {
					for sec := 4; sec <= 20; sec += 2 {
						for _, f := range tracker.observe(snapshot(), nil, at.Add(time.Duration(sec)*time.Second)) {
							if f.link.Event != "TCP_ABSENT_SUSTAINED" {
								t.Fatal("ordinary end classified application crash")
							}
						}
					}
				}
			}
		})
	}
}

func TestVionixTwoAbsentSnapshotsNeverClaimApplicationFailure(t *testing.T) {
	at := time.Now().UTC()
	socket := clubSocketFixture("10.2.3.4:9917", 24, 100)
	var tracker clubLinkTracker
	d := &persistentDiagnostics{base: clubhealth.Diagnostic{PC: "PC08", Version: "0.3.812", Source: "synthetic", Session: strings.Repeat("b", 32), ServicePID: 10}}
	tracker.observe(wp.ClubLinkSnapshot{Sockets: []wp.ClubLinkSocket{socket}}, nil, at)
	for sec := 2; sec <= 4; sec += 2 {
		for _, f := range tracker.observe(wp.ClubLinkSnapshot{}, nil, at.Add(time.Duration(sec)*time.Second)) {
			e, ok := d.clubLinkEvent(f, at.Add(time.Duration(sec)*time.Second))
			if !ok || e.State == "failed" || e.Component == "LANGAME" || e.Component == "CLUB_LINK" {
				t.Fatal("passive absence claimed application failure", e.Component, e.State)
			}
		}
	}
}
