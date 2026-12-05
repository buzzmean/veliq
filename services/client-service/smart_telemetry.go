package clientservice

import (
	"context"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/clubhealth"
	"github.com/buzzmean/veliq/core/flightrecorder"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type smartClientFilter struct {
	boot time.Time
	// Только метки из Windows Event Log приходят от второго наблюдателя.
	mu        sync.Mutex
	contextAt [64]time.Time
	next      int
	recent    map[string]time.Time
}

func newSmartClientFilter(now time.Time, uptime time.Duration) *smartClientFilter {
	f := &smartClientFilter{recent: make(map[string]time.Time)}
	if uptime >= 0 {
		f.boot = now.Add(-uptime)
	}
	return f
}
func (f *smartClientFilter) remember(events []clubhealth.Diagnostic) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range events {
		if e.Code != "SHUTDOWN_REQUESTED" && e.Component != "STORAGE_ISCSI" {
			continue
		}
		found := false
		for _, at := range f.contextAt {
			if at.Equal(e.At) {
				found = true
				break
			}
		}
		if !found {
			f.contextAt[f.next] = e.At
			f.next = (f.next + 1) % len(f.contextAt)
		}
	}
}
func (f *smartClientFilter) restore(j *clubhealth.Journal, now time.Time) {
	if j.SmartRecent != nil {
		f.recent = j.SmartRecent
	} else {
		j.SmartRecent = f.recent
	}
	for _, rows := range [][]clubhealth.JournalRow{j.History, j.Rows} {
		for _, row := range rows {
			e := row.Event
			if e.At.After(now.Add(-time.Hour)) && rateLimited(e) {
				k := e.Component + ":" + e.Code
				if e.At.After(f.recent[k]) && (len(f.recent) < 512 || !f.recent[k].IsZero()) {
					f.recent[k] = e.At
				}
			}
			if e.At.After(now.Add(-15 * time.Minute)) {
				f.remember([]clubhealth.Diagnostic{e})
			}
		}
	}
}
func (f *smartClientFilter) rebootNoise(e clubhealth.Diagnostic, now time.Time) bool {
	if e.Component != "LANGAME" && !strings.HasPrefix(e.Code, "LANGAME_") && e.Code != "VELIQ_CRASH" && e.Component != "CLUB_LINK" {
		return false
	}
	end := f.boot.Add(time.Minute)
	if !f.boot.IsZero() && (now.Before(end) || !e.At.Before(f.boot) && e.At.Before(end)) {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, at := range f.contextAt {
		if !at.IsZero() && e.At.Sub(at).Abs() <= time.Minute {
			return true
		}
	}
	return false
}
func rateLimited(e clubhealth.Diagnostic) bool {
	if e.SmartAlert() || e.State == "failed" {
		return true
	}
	// Прокси и системные наблюдатели сохраняют ошибки в состоянии observed.
	if e.State != "observed" {
		return false
	}
	switch e.Observer {
	case "PROXY_EXCHANGE", "SERVICE_OPERATION":
		return true
	case "WINDOWS_EVENT_LOG":
		switch e.Component {
		case "TLS", "STORAGE_ISCSI", "NETWORK":
			return true
		}
		switch e.Code {
		case "APPLICATION_CRASH", "BUGCHECK", "UNEXPECTED_RESTART":
			return true
		}
	}
	return false
}

func (f *smartClientFilter) allow(e clubhealth.Diagnostic, now time.Time) bool {
	if f.rebootNoise(e, now) {
		return false
	}
	if !rateLimited(e) {
		return true
	}
	k := e.Component + ":" + e.Code
	if now.Sub(f.recent[k]) < time.Hour {
		return false
	}
	if len(f.recent) >= 512 {
		for key, at := range f.recent {
			if now.Sub(at) >= time.Hour {
				delete(f.recent, key)
			}
		}
		if len(f.recent) >= 512 {
			return false
		}
	}
	return true
}

type resourceProvider interface{ Observe() wp.ResourceObservation }
type resourceWatchdog struct {
	cpu                      float64
	hold, high               time.Duration
	ram                      uint64
	cpuReported, ramReported bool
}

func newResourceWatchdog(m Manifest) *resourceWatchdog {
	w := &resourceWatchdog{cpu: m.SmartCPUPercent, hold: time.Duration(m.SmartCPUSeconds) * time.Second, ram: uint64(m.SmartRAMMiB) << 20}
	if w.cpu == 0 {
		w.cpu = 5
	}
	if w.hold == 0 {
		w.hold = time.Minute
	}
	if w.ram == 0 {
		w.ram = 150 << 20
	}
	return w
}
func (w *resourceWatchdog) observe(o wp.ResourceObservation, cores int, emit func(string, clubhealth.ResourceMetrics)) {
	d := o.Delta
	var metrics clubhealth.ResourceMetrics
	if o.Sample.Known&flightrecorder.ResourceWorkingSet != 0 {
		metrics.WorkingSetBytes = o.Sample.WorkingSetBytes
	}
	cpu := float64(0)
	if cores > 0 && d.Known&flightrecorder.ResourceCPU != 0 && d.ElapsedNS > 0 && d.ElapsedNS <= uint64(20*time.Second) {
		cpu = 100 * float64(d.CPUTimeNS) / float64(d.ElapsedNS) / float64(cores)
		metrics.CPUBasisPoints = uint32(math.Round(min(100, cpu) * 100))
	}
	if cpu > w.cpu {
		metrics.CPUBasisPoints = max(1, metrics.CPUBasisPoints)
		w.high += time.Duration(d.ElapsedNS)
		if !w.cpuReported && w.high > w.hold {
			emit("HIGH_CPU_SUSTAINED", metrics)
			w.cpuReported = true
		}
	} else {
		w.high = 0
		w.cpuReported = false
	}
	if metrics.WorkingSetBytes > w.ram {
		if !w.ramReported {
			emit("HIGH_RAM_SUSTAINED", metrics)
			w.ramReported = true
		}
	} else {
		w.ramReported = false
	}
}
func (c *Controller) runResourceWatchdog(ctx context.Context, d *persistentDiagnostics, m Manifest, p resourceProvider) {
	w := newResourceWatchdog(m)
	p.Observe()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	rollback := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		w.observe(p.Observe(), runtime.NumCPU(), func(code string, r clubhealth.ResourceMetrics) {
			e := d.event("SERVICE", "RESOURCE_WATCHDOG", "failed", code)
			e.Resources = r
			d.offer(e, "")
		})
		if c.silentHistory != nil {
			s := c.silentHistory.status(UpdateStatus{Current: BuildSequence})
			if s.State == "rolled_back" && s.PendingVersion != rollback {
				e := d.event("UPDATER", "SILENT_UPDATE", "failed", "UPDATE_ROLLBACK")
				if clubhealth.ValidReason(s.LastError) {
					e.Operation = s.LastError
				}
				d.offer(e, "")
				rollback = s.PendingVersion
			}
		}
	}
}

func prioritizeSmartAlerts(j clubhealth.Journal, b clubhealth.Batch) clubhealth.Batch {
	var critical []clubhealth.Diagnostic
	for _, rows := range [][]clubhealth.JournalRow{j.Rows, j.History} {
		for _, row := range rows {
			if !row.Acked && clubhealth.CriticalAlert(row.Event.Code) && len(critical) < clubhealth.MaxEvents {
				critical = append(critical, row.Event)
			}
		}
	}
	if len(critical) == 0 {
		return b
	}
	for _, e := range b.Events {
		if len(critical) == clubhealth.MaxEvents {
			break
		}
		if !clubhealth.CriticalAlert(e.Code) {
			critical = append(critical, e)
		}
	}
	b.Events = critical
	return b
}
