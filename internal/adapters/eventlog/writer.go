/*
 * @file writer.go
 * @brief Event sink that appends events to a recording, one JSON object per line.
 * @author Santiago Caicedo
 */

package eventlog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Writer appends events to a recording.
type Writer struct {
	buf *bufio.Writer
	enc *json.Encoder
}

// NewWriter returns a Writer that records to w.
func NewWriter(w io.Writer) *Writer {
	buf := bufio.NewWriter(w)
	enc := json.NewEncoder(buf)
	// The output is a log, not HTML: keep <, > and & readable.
	enc.SetEscapeHTML(false)
	return &Writer{buf: buf, enc: enc}
}

// Emit writes one event as one line and flushes it, so a recording that is cut
// short still ends on a complete line.
func (w *Writer) Emit(ev domain.Event) error {
	rec, err := toRecord(ev)
	if err != nil {
		return err
	}
	if err := w.enc.Encode(rec); err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	return w.buf.Flush()
}

// canonicalLine returns the one line a Writer produces for rec, without the
// trailing newline.
func canonicalLine(rec record) ([]byte, error) {
	line, err := marshalPlain(rec)
	if err != nil {
		return nil, fmt.Errorf("encode event: %w", err)
	}
	return line, nil
}
