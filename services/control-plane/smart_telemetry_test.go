package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/clubhealth"
	"github.com/buzzmean/veliq/core/security"
)

// Проверяем именно SQL штатного проектора, включая область видимости владельца.
func TestTelegramAggregatorPostgresProjection(t *testing.T) {
	api, s, _ := accountAPI(t, true)
	python, err := exec.LookPath("python3")
	if alt, e := exec.LookPath("python"); e == nil {
		python, err = alt, nil
	}
	if err != nil {
		t.Skip("требуется Python 3")
	}
	owner := ""
	for _, pc := range []string{"PC08", "PC09"} {
		account, device, key := persistentDeviceFixture(t, s, pc)
		if pc == "PC08" {
			owner = account
		}
		batch := persistentFixtureBatch(pc)
		e := &batch.Events[0]
		e.Component, e.Observer, e.State, e.Code = "SERVICE", "RESOURCE_WATCHDOG", "failed", "HIGH_CPU_SUSTAINED"
		e.EventID, e.NativeCode = 0, 0
		e.Resources = clubhealth.ResourceMetrics{CPUBasisPoints: 812, WorkingSetBytes: 160 << 20}
		proof, err := security.NewProof(device, batch.Audience(), key, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if status, ack := diagnosticRequest(t, api, clubhealth.PersistentRequest{Batch: batch, Proof: proof}); status != 200 || !ack.Accepts(batch) {
			t.Fatal(status, ack)
		}
	}
	ctx := context.Background()
	if _, err = s.DB.Exec(ctx, "UPDATE club_health_persistent_events SET received_at=now()-interval '10 seconds'"); err != nil {
		t.Fatal(err)
	}
	run := func(code string, input []byte) []byte {
		t.Helper()
		cmd := exec.Command(python, "-B", "-c", code, owner)
		cmd.Dir = filepath.Join("..", "..", "handoff", "capacity-alerts-20261126")
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("проектор: %v: %s", err, out)
		}
		return out
	}
	sql := run("import sys; from sources.cp_source import sql_projection; print(sql_projection(sys.argv[1],None,smart=True))", nil)
	conn, err := s.DB.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	results, err := conn.Conn().PgConn().Exec(ctx, string(sql)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var page []byte
	for _, result := range results {
		if len(result.Rows) == 1 && len(result.Rows[0]) == 1 {
			page = result.Rows[0][0]
		}
	}
	if len(page) == 0 {
		t.Fatal("нет страницы PostgreSQL")
	}
	out := run("import sys,json,socket; from sources.cp_source import CPSource; p=CPSource(sys.argv[1],socket.gethostname(),runner=lambda _:sys.stdin.buffer.read(),smart=True); print(json.dumps(p.poll()['incidents']))", page)
	var rows []struct {
		PC, Code string
		CPU, RAM int
	}
	if err = json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].PC != "PC08" || rows[0].Code != "HIGH_CPU_SUSTAINED" || rows[0].CPU != 812 || rows[0].RAM != 160<<20 {
		t.Fatalf("видимые инциденты: %+v", rows)
	}
}
