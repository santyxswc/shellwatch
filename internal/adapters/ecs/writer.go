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
	"bytes"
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

// maxLine is the length that a line does not reach. The journal of systemd
// breaks one of 48 KiB in two, and neither half is JSON. Whoever is watched
// could bring that about, with many processes one under the other and names
// that are written as escapes, and no tool would take the alert.
const maxLine = 40 << 10

// write numbers a document and writes it as one line. It is written at once:
// an alert that waits in a buffer is late, and lost if the sensor is killed.
func (w *Writer) write(doc *document) error {
	w.lines++
	doc.Event.Sequence = w.lines
	if w.origin.Run != "" {
		doc.Event.ID = fmt.Sprintf("%s-%d", w.origin.Run, w.lines)
	}
	line, err := encode(doc)
	if err == nil && len(line) > maxLine {
		if err = doc.shorten(len(line) - maxLine); err == nil {
			line, err = encode(doc)
		}
	}
	if err != nil {
		return fmt.Errorf("encode alert: %w", err)
	}
	_, err = w.w.Write(line)
	return err
}

// encode returns a value as one line of JSON.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return buf.Bytes(), err
}

// shorten takes at least that many bytes out of the document, or as many as it
// can. It leaves out the farthest ancestors and the last relays, from the
// longer of the two lists first, and says how many. They are the only parts
// whose number the watched system chooses. One of each stays.
func (doc *document) shorten(bytes int) error {
	own := &doc.Shellwatch
	for bytes > 0 {
		var last any
		ancestors, relays := len(own.Lineage), len(own.Relays)
		switch {
		case relays > 1 && relays > ancestors:
			last = own.Relays[relays-1]
			own.Relays = own.Relays[:relays-1]
			own.RelaysLeftOut++
		case ancestors > 1:
			last = own.Lineage[ancestors-1]
			own.Lineage = own.Lineage[:ancestors-1]
			own.LineageLeftOut++
		default:
			return nil
		}
		// With the line break, which counts for the comma.
		out, err := encode(last)
		if err != nil {
			return err
		}
		bytes -= len(out)
	}
	return nil
}
