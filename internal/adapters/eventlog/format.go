/*
 * @file format.go
 * @brief The recording format: one JSON object per line, versioned, with a lossless encoding for the byte
 *        strings that come from the kernel.
 * @author Santiago Caicedo
 */

// Package eventlog reads and writes recordings of kernel events as JSON Lines.
// A recording replays through the same engine as live events, which is what
// lets the detection logic be tested without a kernel or root.
package eventlog

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Version is the format version written to every line. A reader refuses lines
// of a version it does not know instead of guessing.
const Version = 1

// record is one line of a recording. Exactly one payload is present: the one
// named by Kind.
type record struct {
	V      int       `json:"v"`
	Kind   string    `json:"kind"`
	BootNs uint64    `json:"boot_ns"`
	Time   time.Time `json:"time"`
	Exec   *execRec  `json:"exec,omitempty"`
}

// procRec is the recorded form of domain.ProcKey.
type procRec struct {
	PID     uint32 `json:"pid"`
	StartNs uint64 `json:"start_ns"`
}

// execRec is the recorded form of domain.Exec.
type execRec struct {
	Proc              procRec `json:"proc"`
	Parent            procRec `json:"parent"`
	UID               uint32  `json:"uid"`
	EUID              uint32  `json:"euid"`
	Comm              text    `json:"comm"`
	Filename          text    `json:"filename"`
	FilenameTruncated bool    `json:"filename_truncated,omitempty"`
}

// text is a byte string that came from the kernel, chosen by whatever process
// is being watched. Linux does not require paths or process names to be UTF-8,
// and JSON strings cannot hold arbitrary bytes, so it is written as a JSON
// string when it is valid UTF-8 and as {"b64": "..."} otherwise. Either way
// the exact bytes survive a round trip.
//
// The JSON string is written in printable ASCII only: everything else is a
// \u escape. A recording therefore never carries a terminal control sequence
// or a character that reorders the text around it, whatever it is viewed
// with, and its spelling does not depend on the Unicode tables of the Go
// release that wrote it.
type text string

// rawText is the form text takes when it is not valid UTF-8.
type rawText struct {
	B64 string `json:"b64"`
}

// MarshalJSON implements json.Marshaler.
func (t text) MarshalJSON() ([]byte, error) {
	if utf8.ValidString(string(t)) {
		return appendASCIIString(make([]byte, 0, len(t)+2), string(t)), nil
	}
	return marshalPlain(rawText{B64: base64.StdEncoding.EncodeToString([]byte(t))})
}

// appendASCIIString appends s, which must be valid UTF-8, as a JSON string
// made only of printable ASCII characters.
func appendASCIIString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	escape := func(dst []byte, u rune) []byte {
		return append(dst, '\\', 'u', hex[u>>12&0xf], hex[u>>8&0xf], hex[u>>4&0xf], hex[u&0xf])
	}
	dst = append(dst, '"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			dst = append(dst, '\\', byte(r))
		case r >= 0x20 && r < 0x7f:
			dst = append(dst, byte(r))
		case r == '\n':
			dst = append(dst, '\\', 'n')
		case r == '\r':
			dst = append(dst, '\\', 'r')
		case r == '\t':
			dst = append(dst, '\\', 't')
		case r < 0x10000:
			dst = escape(dst, r)
		default:
			hi, lo := utf16.EncodeRune(r)
			dst = escape(escape(dst, hi), lo)
		}
	}
	return append(dst, '"')
}

// marshalPlain encodes v like json.Marshal but leaves <, > and & as they are:
// a recording is a log, not something embedded in HTML.
func marshalPlain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (t *text) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*t = text(s)
		return nil
	}
	var raw rawText
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("want a string or {\"b64\": ...}: %w", err)
	}
	b, err := base64.StdEncoding.DecodeString(raw.B64)
	if err != nil {
		return fmt.Errorf("decode b64: %w", err)
	}
	*t = text(b)
	return nil
}

// toRecord converts an event to its recorded form.
func toRecord(ev domain.Event) (record, error) {
	rec := record{V: Version, Kind: ev.Kind.String(), BootNs: ev.BootNs, Time: ev.Time.UTC()}
	switch ev.Kind {
	case domain.KindExec:
		if ev.Exec == nil {
			return record{}, errors.New("exec event without its payload")
		}
		rec.Exec = &execRec{
			Proc:              procRec(ev.Exec.Proc),
			Parent:            procRec(ev.Exec.Parent),
			UID:               ev.Exec.UID,
			EUID:              ev.Exec.EUID,
			Comm:              text(ev.Exec.Comm),
			Filename:          text(ev.Exec.Filename),
			FilenameTruncated: ev.Exec.FilenameTruncated,
		}
	default:
		return record{}, fmt.Errorf("cannot record an event of kind %s", ev.Kind)
	}
	return rec, nil
}

// toEvent converts a recorded line back to an event, rejecting anything a
// writer of this version would not have produced.
func (rec record) toEvent() (domain.Event, error) {
	if rec.V != Version {
		return domain.Event{}, fmt.Errorf("format version %d is not supported (this build reads version %d)", rec.V, Version)
	}
	kind, ok := domain.ParseKind(rec.Kind)
	if !ok {
		return domain.Event{}, fmt.Errorf("unknown event kind %q", rec.Kind)
	}
	ev := domain.Event{Kind: kind, BootNs: rec.BootNs, Time: rec.Time.UTC()}
	switch kind { //nolint:gocritic // one case per kind of event; the switch grows with the format
	case domain.KindExec:
		if rec.Exec == nil {
			return domain.Event{}, errors.New("exec event without its \"exec\" object")
		}
		ev.Exec = &domain.Exec{
			Proc:              domain.ProcKey(rec.Exec.Proc),
			Parent:            domain.ProcKey(rec.Exec.Parent),
			UID:               rec.Exec.UID,
			EUID:              rec.Exec.EUID,
			Comm:              string(rec.Exec.Comm),
			Filename:          string(rec.Exec.Filename),
			FilenameTruncated: rec.Exec.FilenameTruncated,
		}
	}
	return ev, nil
}
