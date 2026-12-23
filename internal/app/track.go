/*
 * @file track.go
 * @brief Keeps the process table in step with the events on their way to a sink.
 * @author Santiago Caicedo
 */

package app

import (
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Tracker is a sink that applies every event to a process table and then hands
// it on. Whatever comes after it can therefore ask the table about the process
// an event is about, and gets the state the event left: the image and the
// arguments of an execution are already those of the new program.
//
// The table is not safe for concurrent use, so the sink that follows must read
// it only while it is handling an event.
type Tracker struct {
	table *proctable.Table
	next  EventSink
}

// NewTracker returns a Tracker that updates table and passes events to next.
func NewTracker(table *proctable.Table, next EventSink) *Tracker {
	return &Tracker{table: table, next: next}
}

// Emit applies the event to the table and passes it on.
func (t *Tracker) Emit(ev domain.Event) error {
	t.table.Apply(ev)
	return t.next.Emit(ev)
}
