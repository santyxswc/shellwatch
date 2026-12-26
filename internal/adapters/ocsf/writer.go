/*
 * @file writer.go
 * @brief Writes alerts as JSON Lines in the form of the Open Cybersecurity Schema Framework (ADR 0024).
 * @author Santiago Caicedo
 */

// Package ocsf writes alerts for the tools that take the Open Cybersecurity
// Schema Framework (OCSF). Each alert is a line of JSON that is a Detection
// Finding of that schema, and each loss of the sensor an Application Error.
// What the schema has no attribute for is under "unmapped", which is the place
// that it gives to the fields of a source.
package ocsf

import (
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// SchemaVersion is the version of the schema that the names and the numbers
// are taken from.
const SchemaVersion = "1.10.0"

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
	return w.write(w.finding(&a))
}

// Emit writes an event that says that others were lost, and nothing for the
// rest.
func (w *Writer) Emit(ev domain.Event) error {
	if ev.Kind != domain.KindLoss || ev.Loss == nil {
		return nil
	}
	return w.write(w.loss(ev))
}

// write numbers a document and writes it as one line. It is written at once:
// an alert that waits in a buffer is late, and lost if the sensor is killed.
func (w *Writer) write(doc *document) error {
	w.lines++
	doc.Metadata.Sequence = w.lines
	if w.origin.Run != "" {
		doc.Metadata.UID = fmt.Sprintf("%s-%d", w.origin.Run, w.lines)
	}
	line, err := alertline.Line(doc)
	if err != nil {
		return fmt.Errorf("encode alert: %w", err)
	}
	_, err = w.w.Write(line)
	return err
}
