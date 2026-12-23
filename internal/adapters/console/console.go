/*
 * @file console.go
 * @brief Event sink for people: one readable line per event, with every string that came from the monitored
 *        system escaped before it reaches the terminal.
 * @author Santiago Caicedo
 */

// Package console prints events for a person reading a terminal.
package console

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// timeLayout is the timestamp format of a line.
const timeLayout = "15:04:05.000000"

// Writer prints one line per event.
type Writer struct {
	w   io.Writer
	loc *time.Location
}

// NewWriter returns a Writer that prints to w with timestamps in loc.
func NewWriter(w io.Writer, loc *time.Location) *Writer {
	return &Writer{w: w, loc: loc}
}

// Emit prints one event. Process names and paths are chosen by whoever runs the
// process, so they are always quoted: an escape sequence or a newline in a file
// name must not be able to rewrite the screen or forge a line.
func (c *Writer) Emit(ev domain.Event) error {
	ts := ev.Time.In(c.loc).Format(timeLayout)
	switch ev.Kind {
	case domain.KindExec:
		if ev.Exec == nil {
			return fmt.Errorf("exec event without its payload")
		}
		e := ev.Exec
		truncated := ""
		if e.FilenameTruncated {
			truncated = " (truncated)"
		}
		_, err := fmt.Fprintf(c.w, "%s exec pid=%d ppid=%d uid=%d euid=%d comm=%s file=%s%s\n",
			ts, e.Proc.PID, e.Parent.PID, e.UID, e.EUID, quote(e.Comm), quote(e.Filename), truncated)
		return err
	default:
		_, err := fmt.Fprintf(c.w, "%s %s\n", ts, ev.Kind)
		return err
	}
}

// quote returns s as a double-quoted string in which control characters,
// invisible formatting characters and invalid UTF-8 are escaped.
func quote(s string) string {
	return strconv.Quote(s)
}
