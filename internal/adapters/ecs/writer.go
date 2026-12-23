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
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// SchemaVersion is the version of the schema that the names are taken from.
const SchemaVersion = "9.6.0"

// Origin says where alerts come from. The machine is not known in a replay: a
// recording does not say on which one it was made.
type Origin struct {
	// Version is that of the sensor.
	Version string
	// Run is an id that no other run of the sensor has.
	Run string
	// Hostname is the name of the machine and BootID the id that the kernel
	// made for itself when it started.
	Hostname string
	BootID   string
}

// Writer writes alerts, and the losses of the sensor, one JSON object per
// line. It is a sink for events too, so that it can say when some were lost:
// a search that finds nothing has to be able to tell that apart from a sensor
// that could not see. The other events are not written.
type Writer struct {
	buf    *bufio.Writer
	enc    *json.Encoder
	origin Origin
	// lines is how many were written.
	lines uint64
}

// NewWriter returns a Writer for the alerts of a run of the sensor.
func NewWriter(w io.Writer, origin Origin) *Writer {
	buf := bufio.NewWriter(w)
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	return &Writer{buf: buf, enc: enc, origin: origin}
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

// write numbers a document and writes it as one line. It is flushed at once:
// an alert that waits in a buffer is late, and lost if the sensor is killed.
func (w *Writer) write(doc *document) error {
	w.lines++
	doc.Event.Sequence = w.lines
	if w.origin.Run != "" {
		doc.Event.ID = fmt.Sprintf("%s-%d", w.origin.Run, w.lines)
	}
	if err := w.enc.Encode(doc); err != nil {
		return fmt.Errorf("encode alert: %w", err)
	}
	return w.buf.Flush()
}
