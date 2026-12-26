/*
 * @file writer.go
 * @brief Writes alerts as JSON Lines with the field names of the Elastic Common Schema.
 * @author Santiago Caicedo
 */

// Package ecs writes alerts for the tools that collect and search them. Each
// one is a line of JSON with the names of the Elastic Common Schema (ECS), so
// that a query about a process or an address finds the alerts of the sensor
// next to what other sources say. What the schema has no name for is under
// "shellwatch", which is how it asks for the fields of a product to be named.
package ecs

import (
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// SchemaVersion is the version of the schema that the names are taken from.
const SchemaVersion = "9.6.0"

// Origin says where alerts come from. The machine is not known in a replay: a
// recording does not say on which one it was made.
type Origin = alertline.Origin

// Writer writes alerts, and the losses of the sensor, one JSON object per
// line. It is a sink for events too, so that it can say when some were lost:
// a search that finds nothing has to be able to tell that apart from a sensor
// that could not see. The other events are not written.
type Writer struct {
	w      io.Writer
	origin Origin
	// lines is how many were written.
	lines uint64
}

// NewWriter returns a Writer for the alerts of a run of the sensor.
func NewWriter(w io.Writer, origin Origin) *Writer {
	return &Writer{w: w, origin: origin}
}

// Alert writes an alert.
func (w *Writer) Alert(a detect.Alert) error {
	return w.write(w.alert(&a))
}

// Emit writes an event that says that others were lost, and nothing for the
// rest.
func (w *Writer) Emit(ev domain.Event) error {
	if ev.Kind != domain.KindLoss || ev.Loss == nil {
		return nil
	}
	return w.write(w.loss(ev))
}

// maxLine is the length that a line does not reach.
const maxLine = alertline.MaxLine

// write numbers a document and writes it as one line. It is written at once:
// an alert that waits in a buffer is late, and lost if the sensor is killed.
func (w *Writer) write(doc *document) error {
	w.lines++
	doc.Event.Sequence = w.lines
	if w.origin.Run != "" {
		doc.Event.ID = fmt.Sprintf("%s-%d", w.origin.Run, w.lines)
	}
	line, err := alertline.Line(doc)
	if err != nil {
		return fmt.Errorf("encode alert: %w", err)
	}
	_, err = w.w.Write(line)
	return err
}

// Ancestors says how many processes of the lineage are written, the subject
// among them.
func (doc *document) Ancestors() int {
	return len(doc.Shellwatch.Lineage)
}

// Relays says how many relays are written.
func (doc *document) Relays() int {
	return len(doc.Shellwatch.Relays)
}

// DropAncestor leaves out the farthest ancestor, and counts it.
func (doc *document) DropAncestor() []any {
	own := &doc.Shellwatch
	last := own.Lineage[len(own.Lineage)-1]
	own.Lineage = own.Lineage[:len(own.Lineage)-1]
	own.LineageLeftOut++
	return []any{last}
}

// DropRelay leaves out the last relay, and counts it.
func (doc *document) DropRelay() []any {
	own := &doc.Shellwatch
	last := own.Relays[len(own.Relays)-1]
	own.Relays = own.Relays[:len(own.Relays)-1]
	own.RelaysLeftOut++
	return []any{last}
}
