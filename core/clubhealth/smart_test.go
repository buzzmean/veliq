package clubhealth

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestSmartTelemetryMetricsWire(t *testing.T) {
	now := time.Now().UTC()
	e := diagnosticFixture(1, now)
	raw, _ := json.Marshal(e)
	if bytes.Contains(raw, []byte("resources")) {
		t.Fatal("изменился исходный формат")
	}
	e.Component, e.Observer, e.Code = "SERVICE", "RESOURCE_WATCHDOG", "HIGH_CPU_SUSTAINED"
	e.Resources = ResourceMetrics{CPUBasisPoints: 801, WorkingSetBytes: 180 << 20}
	b := Batch{Protocol: 1, Events: []Diagnostic{e}}
	if b.Validate(now) != nil {
		t.Fatal(b.Validate(now))
	}
	original := b.Audience()
	b.Events[0].Resources.CPUBasisPoints++
	if original == b.Audience() {
		t.Fatal("метрики не вошли в подпись")
	}
	b.Events[0].Resources.CPUBasisPoints = 10001
	if b.Validate(now) == nil {
		t.Fatal("принят CPU выше 100%")
	}
}
