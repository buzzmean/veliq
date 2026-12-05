package clientservice

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/clubhealth"
	"github.com/buzzmean/veliq/core/flightrecorder"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestSmartTelemetryRebootNoise(t *testing.T) {
	now := time.Now()
	for _, marker := range []clubhealth.Diagnostic{{Component: "WINDOWS", Code: "SHUTDOWN_REQUESTED", At: now}, {Component: "STORAGE_ISCSI", At: now}} {
		f := newSmartClientFilter(now, time.Hour)
		f.remember([]clubhealth.Diagnostic{marker})
		for _, e := range []clubhealth.Diagnostic{{Component: "LANGAME", Code: "LANGAME_ERROR"}, {Code: "VELIQ_CRASH"}, {Component: "CLUB_LINK", Code: "CONNECTION_LOST"}} {
			e.At = now.Add(-time.Second)
			if f.allow(e, now) {
				t.Fatal(marker, e)
			}
		}
		if !f.allow(clubhealth.Diagnostic{Component: "SERVICE", Code: "VELIQ_PANIC", At: now}, now) {
			t.Fatal("паника подавлена")
		}
	}
	e := clubhealth.Diagnostic{Component: "LANGAME", Code: "LANGAME_ERROR", At: now}
	if newSmartClientFilter(now, 59*time.Second).allow(e, now) || !newSmartClientFilter(now, time.Minute).allow(e, now) {
		t.Fatal("граница загрузки Windows")
	}
	e.At = now.Add(-4 * time.Minute)
	if !newSmartClientFilter(now, 3*time.Minute).allow(e, now) {
		t.Fatal("независимый сбой до перезагрузки должен сохраниться")
	}

}

func TestSmartTelemetryHourAndBaseline(t *testing.T) {
	now := time.Now()
	e := clubhealth.Diagnostic{Component: "LANGAME", Code: "LANGAME_ERROR", At: now}
	f := newSmartClientFilter(now, time.Hour)
	if !f.allow(e, now) {
		t.Fatal("первое событие")
	}
	f.recent["LANGAME:LANGAME_ERROR"] = now
	if f.allow(e, now.Add(time.Hour-time.Nanosecond)) || !f.allow(e, now.Add(time.Hour)) {
		t.Fatal("часовое окно")
	}
	for _, tc := range []struct {
		name  string
		smart bool
		want  int
	}{{"enabled", true, 1}, {"baseline", false, 11}} {
		t.Run(tc.name, func(t *testing.T) {
			d := diagnosticRuntimeFixture()
			if tc.smart {
				d.smart = newSmartClientFilter(now, time.Hour)
			}
			var saved clubhealth.Journal
			d.write = func(raw []byte) error { return json.Unmarshal(raw, &saved) }
			for range 11 {
				d.offer(d.event("LANGAME", "WINDOWS_EVENT_LOG", "observed", "LANGAME_ERROR"), "")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			d.run(ctx, filepath.Join(t.TempDir(), "journal.json"), "fixture")
			n := 0
			for _, e := range saved.Batch().Events {
				if e.Code == "LANGAME_ERROR" {
					n++
				}
			}
			if n != tc.want {
				t.Fatalf("к отправке %d, ожидалось %d", n, tc.want)
			}
			restart := newSmartClientFilter(now, time.Hour)
			restart.restore(&saved, now)
			if restart.allow(e, now.Add(time.Minute)) {
				t.Fatal("повтор после перезапуска")
			}
		})
	}
}

func TestSmartTelemetryRestartAfterOldWindowsEvent(t *testing.T) {
	now := time.Now().UTC()
	d := diagnosticRuntimeFixture()
	d.smart = newSmartClientFilter(now, 24*time.Hour)
	path := filepath.Join(t.TempDir(), "journal.json")
	d.write = func(raw []byte) error { return os.WriteFile(path, raw, 0600) }
	e := d.event("LANGAME", "WINDOWS_EVENT_LOG", "observed", "LANGAME_ERROR")
	e.At = now.Add(-2 * time.Hour)
	d.offer(e, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.run(ctx, path, "fixture")
	restart := newSmartClientFilter(now, 24*time.Hour)
	j := clubhealth.LoadJournal(path, "fixture", now)
	restart.restore(&j, now)
	if restart.allow(e, now.Add(59*time.Minute)) || !restart.allow(e, now.Add(61*time.Minute)) {
		t.Fatal("дедупликация должна переживать перезапуск и считать час от обработки")
	}
}

func TestSmartTelemetryClubLink(t *testing.T) {
	now := time.Now()
	up := wp.ClubLinkSnapshot{Sockets: []wp.ClubLinkSocket{clubSocketFixture("10.2.3.4:9234", 12, 34)}}
	for _, tc := range []struct {
		down  time.Duration
		smart bool
		want  int
	}{{10 * time.Second, true, 0}, {34 * time.Second, true, 2}, {10 * time.Second, false, 2}} {
		tr := clubLinkTracker{}
		if tc.smart {
			tr.minAbsent = 30 * time.Second
		}
		tr.observe(up, nil, now)
		var facts []clubLinkFact
		for s := clubLinkInterval; s < tc.down; s += clubLinkInterval {
			facts = append(facts, tr.observe(wp.ClubLinkSnapshot{}, nil, now.Add(s))...)
		}
		facts = append(facts, tr.observe(up, nil, now.Add(tc.down))...)
		if len(facts) != tc.want {
			t.Fatal(tc, facts)
		}
		if len(facts) == 2 && (facts[0].link.Event != "CONNECTION_LOST" || facts[1].link.Event != "CONNECTION_RESTORED" || facts[0].link.LinkID != facts[1].link.LinkID) {
			t.Fatal(facts)
		}
	}
}
func TestResourceWatchdog(t *testing.T) {
	w := newResourceWatchdog(Manifest{})
	counts := map[string]int{}
	sample := func(cpu int, ram uint64) {
		o := wp.ResourceObservation{Sample: flightrecorder.ResourceSample{WorkingSetBytes: ram, Known: flightrecorder.ResourceWorkingSet}, Delta: wp.ResourceDelta{ElapsedNS: uint64(15 * time.Second), CPUTimeNS: uint64(15*time.Second) * uint64(cpu) * 4 / 100, Known: flightrecorder.ResourceCPU}}
		w.observe(o, 4, func(code string, r clubhealth.ResourceMetrics) {
			counts[code]++
			if r.CPUBasisPoints != uint32(cpu*100) || r.WorkingSetBytes != ram {
				t.Fatal(r)
			}
		})
	}
	sample(10, 150<<20)
	sample(0, 0)
	for range 4 {
		sample(8, 150<<20)
	}
	if len(counts) != 0 {
		t.Fatal(counts)
	}
	for range 10 {
		sample(8, 151<<20)
	}
	if counts["HIGH_CPU_SUSTAINED"] != 1 || counts["HIGH_RAM_SUSTAINED"] != 1 {
		t.Fatal(counts)
	}
}
