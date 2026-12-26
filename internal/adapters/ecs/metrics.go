/*
 * @file metrics.go
 * @brief Writes what the sensor says about itself.
 * @author Santiago Caicedo
 */

package ecs

import (
	"fmt"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
	"github.com/santyxswc/shellwatch/internal/app"
)

// metrics are the counts of a run, all of them from its start.
type metrics struct {
	Uptime     float64           `json:"uptime_seconds"`
	Events     uint64            `json:"events"`
	EventsBy   []alertline.Count `json:"events_by_kind,omitempty"`
	Lost       uint64            `json:"events_lost"`
	Undecoded  uint64            `json:"events_undecodable"`
	Alerts     uint64            `json:"alerts"`
	Repeated   uint64            `json:"alerts_repeated"`
	Incidents  uint64            `json:"incidents"`
	Signals    uint64            `json:"signals"`
	Excepted   uint64            `json:"signals_excepted"`
	Refused    uint64            `json:"executions_refused"`
	Exceptions []exceptionCount  `json:"exceptions,omitempty"`
	Questions  questions         `json:"questions"`
	Processes  int               `json:"processes"`
	GivenUp    givenUp           `json:"given_up"`
	CPU        float64           `json:"cpu_seconds"`
	MaxMemory  uint64            `json:"max_memory_bytes"`
	Programs   []programCost     `json:"programs,omitempty"`
}

type exceptionCount struct {
	ID    text   `json:"id"`
	Count uint64 `json:"count"`
}

// questions are those to the kernel about who holds a file.
type questions struct {
	Asked      uint64 `json:"asked"`
	Unanswered uint64 `json:"unanswered"`
	Dropped    uint64 `json:"dropped"`
}

// givenUp counts what the sensor stopped following to stay within its bounds.
type givenUp struct {
	Processes uint64 `json:"processes"`
	Incidents uint64 `json:"incidents"`
	Suspects  uint64 `json:"suspects"`
}

type programCost struct {
	Name    string `json:"name"`
	Runs    uint64 `json:"runs"`
	TimeNs  int64  `json:"time_ns"`
	Skipped uint64 `json:"skipped"`
}

// Metrics writes the state of the sensor.
func (w *Writer) Metrics(m app.Metrics) error {
	doc := w.base(m.Time)
	doc.Message = text(fmt.Sprintf("the sensor has been watching for %s", m.Uptime.Round(time.Second)))
	doc.Event.Kind = "metric"
	doc.Event.Dataset = product + ".metrics"
	doc.Event.Action = "sensor-metrics"
	out := &metrics{
		Uptime:    m.Uptime.Seconds(),
		Undecoded: m.Source.Undecodable,
		Alerts:    m.Detect.Alerts,
		Repeated:  m.Detect.Repeated,
		Incidents: m.Detect.Opened,
		Signals:   m.Detect.Signals,
		Excepted:  m.Detect.Excepted,
		Refused:   m.Detect.Refused,
		Questions: questions{Asked: m.Detect.Asked, Unanswered: m.Detect.Unanswered, Dropped: m.Source.Unasked},
		Processes: m.Processes,
		GivenUp:   givenUp{Processes: m.Table.Evicted, Incidents: m.Detect.Evicted, Suspects: m.Detect.Unwatched},
		CPU:       m.CPU.Seconds(),
		MaxMemory: m.MaxMemory,
	}
	out.Events, out.EventsBy = alertline.ByKind(m.Events)
	out.Lost, doc.Shellwatch.Lost = alertline.ByKind(m.Source.Lost)
	for _, hit := range m.Exceptions {
		out.Exceptions = append(out.Exceptions, exceptionCount{ID: text(hit.ID), Count: hit.Count})
	}
	for _, p := range m.Source.Programs {
		out.Programs = append(out.Programs, programCost{Name: p.Name, Runs: p.Runs, TimeNs: p.Time.Nanoseconds(), Skipped: p.Skipped})
	}
	doc.Shellwatch.Metrics = out
	return w.write(doc)
}
