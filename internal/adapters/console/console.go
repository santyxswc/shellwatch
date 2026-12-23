/*
 * @file console.go
 * @brief Event sink for people: one readable line per event, with every string that came from the monitored
 *        system escaped before it reaches the terminal.
 * @author Santiago Caicedo
 */

// Package console prints events for a person reading a terminal.
package console

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// timeLayout is the timestamp format of a line.
const timeLayout = "15:04:05.000000"

// errNoPayload is returned for an event that lacks the payload its kind names.
var errNoPayload = errors.New("event without the payload of its kind")

// Writer prints one line per event.
type Writer struct {
	w    io.Writer
	loc  *time.Location
	only map[domain.Kind]bool
}

// NewWriter returns a Writer that prints every event to w with timestamps in
// loc.
func NewWriter(w io.Writer, loc *time.Location) *Writer {
	return &Writer{w: w, loc: loc}
}

// Only makes the Writer print just the given kinds of event and returns it. A
// machine forks and exits far more often than a person can read; the stream
// still carries everything, this only chooses what is shown.
func (c *Writer) Only(kinds ...domain.Kind) *Writer {
	c.only = make(map[domain.Kind]bool, len(kinds))
	for _, k := range kinds {
		c.only[k] = true
	}
	return c
}

// Emit prints one event. Process names, paths and arguments are chosen by
// whoever runs the process, so they are always quoted: an escape sequence or a
// newline in a file name must not be able to rewrite the screen or forge a
// line.
func (c *Writer) Emit(ev domain.Event) error {
	if c.only != nil && !c.only[ev.Kind] {
		return nil
	}
	body, err := describe(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.w, "%s %s %s\n", ev.Time.In(c.loc).Format(timeLayout), ev.Kind, body)
	return err
}

// describe returns what a line says after its timestamp and kind.
func describe(ev domain.Event) (string, error) {
	switch {
	case ev.Kind == domain.KindExec && ev.Exec != nil:
		e := ev.Exec
		return fmt.Sprintf("%s file=%s%s args=%s%s",
			process(e.Process), quote(e.Filename), cut(e.FilenameTruncated), quoteAll(e.Args), cut(e.ArgsTruncated)), nil
	case ev.Kind == domain.KindFork && ev.Fork != nil:
		return process(ev.Fork.Process), nil
	case ev.Kind == domain.KindExit && ev.Exit != nil:
		e := ev.Exit
		if sig := e.Signal(); sig != 0 {
			return fmt.Sprintf("pid=%d signal=%d", e.Proc.PID, sig), nil
		}
		return fmt.Sprintf("pid=%d status=%d", e.Proc.PID, e.ExitStatus()), nil
	case ev.Kind == domain.KindSnapshot && ev.Snapshot != nil:
		s := ev.Snapshot
		if s.KernelThread {
			return process(s.Process) + " kernel-thread", nil
		}
		return fmt.Sprintf("%s exe=%s", process(s.Process), quote(s.ExePath)), nil
	case ev.Kind == domain.KindCgroup && ev.Cgroup != nil:
		g := ev.Cgroup
		existing := ""
		if g.Existing {
			existing = " existing"
		}
		return fmt.Sprintf("id=%d path=%s%s%s", g.ID, quote(g.Path), cut(g.PathTruncated), existing), nil
	case ev.Kind == domain.KindCgroupGone && ev.CgroupGone != nil:
		return fmt.Sprintf("id=%d", ev.CgroupGone.ID), nil
	case ev.Kind == domain.KindLoss && ev.Loss != nil:
		return losses(ev.Loss), nil
	default:
		return "", fmt.Errorf("%s %w", ev.Kind, errNoPayload)
	}
}

// process returns the part of a line that every event about a process shares.
func process(p domain.Process) string {
	return fmt.Sprintf("pid=%d ppid=%d uid=%d euid=%d comm=%s", p.Key.PID, p.Parent.PID, p.UID, p.EUID, quote(p.Comm))
}

// losses says how many records of each kind the kernel dropped, in a fixed
// order.
func losses(l *domain.Loss) string {
	parts := make([]string, 0, len(l.Lost))
	for kind, n := range l.Lost {
		parts = append(parts, fmt.Sprintf("%s=%d", kind, n))
	}
	slices.Sort(parts)
	return "the kernel dropped records: " + strings.Join(parts, " ")
}

// cut returns the marker shown after a value that did not fit in its record.
func cut(truncated bool) string {
	if truncated {
		return " (truncated)"
	}
	return ""
}

// quoteAll quotes every element of a list.
func quoteAll(list []string) string {
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = quote(s)
	}
	return "[" + strings.Join(quoted, " ") + "]"
}

// quote returns s as a double-quoted string in which control characters,
// invisible formatting characters and invalid UTF-8 are escaped.
func quote(s string) string {
	return strconv.Quote(s)
}
