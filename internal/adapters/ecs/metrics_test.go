/*
 * @file metrics_test.go
 * @brief Tests of what the sensor writes about itself.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// sensorState is a report in which every number is another one.
func sensorState() app.Metrics {
	return app.Metrics{
		Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Uptime: 90 * time.Second,
		Events: map[domain.Kind]uint64{domain.KindExit: 5, domain.KindExec: 7},
		Source: app.SourceMetrics{
			Lost: map[domain.Kind]uint64{domain.KindFork: 3}, Undecodable: 21, Unasked: 22,
			Programs: []app.ProgramCost{{Name: "sw_exec", Runs: 31, Time: 32 * time.Microsecond, Skipped: 33}},
		},
		Detect:    detect.Stats{Signals: 41, Alerts: 42, Repeated: 54, Excepted: 43, Opened: 44, Evicted: 45, Asked: 46, Unanswered: 47, Unwatched: 48, Refused: 55},
		Table:     proctable.Stats{Evicted: 51},
		Processes: 52, Exceptions: []detect.Hit{{ID: "sshd", Count: 53}},
		CPU: 1500 * time.Millisecond, MaxMemory: 4096,
	}
}

func TestTheMetrics(t *testing.T) {
	var out bytes.Buffer
	if err := NewWriter(&out, origin()).Metrics(sensorState()); err != nil {
		t.Fatal(err)
	}
	expect(t, decode(t, out.Bytes()), map[string]string{
		"event.kind": `"metric"`, "event.dataset": `"shellwatch.metrics"`, "event.severity": "null", "rule": "null", "process": "null",
		"shellwatch.lost": `[{"count":3,"kind":"fork"}]`,
		"shellwatch.metrics": `{"alerts":42,"alerts_repeated":54,"cpu_seconds":1.5,"events":12,"events_by_kind":[{"count":7,"kind":"exec"},{"count":5,"kind":"exit"}],` +
			`"events_lost":3,"events_undecodable":21,"exceptions":[{"count":53,"id":"sshd"}],"executions_refused":55,"given_up":{"incidents":45,"processes":51,"suspects":48},` +
			`"incidents":44,"max_memory_bytes":4096,"processes":52,"programs":[{"name":"sw_exec","runs":31,"skipped":33,"time_ns":32000}],` +
			`"questions":{"asked":46,"dropped":22,"unanswered":47},"signals":41,"signals_excepted":43,"uptime_seconds":90}`,
	})
}

func TestTheDocumentedMetricsAreThoseThatAreWritten(t *testing.T) {
	var out bytes.Buffer
	if err := NewWriter(&out, origin()).Metrics(sensorState()); err != nil {
		t.Fatal(err)
	}
	written, _ := at(decode(t, out.Bytes()), "shellwatch.metrics").(map[string]any)
	data, err := os.ReadFile("../../../docs/alerts.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(data), "| Field of `shellwatch.metrics`")
	table, _, _ = strings.Cut(table, "\n\n")
	named := 0
	for line := range strings.Lines(table) {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(strings.Split(line, "|")[1], -1) {
			named++
			if _, ok := written[m[1]]; !ok {
				t.Errorf("docs/alerts.md names %s, which is not written", m[1])
			}
		}
	}
	if named != len(written) {
		t.Errorf("docs/alerts.md names %d fields and %d are written", named, len(written))
	}
}
