/*
 * @file reader.go
 * @brief Event source that replays a recording. It is strict: a line it does not fully understand is an error,
 *        never a silently different event.
 * @author Santiago Caicedo
 */

package eventlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// MaxLineBytes bounds the length of a line. A recording is input like any
// other and must not be able to exhaust memory.
const MaxLineBytes = 1 << 20

// Reader replays a recording as an event source.
type Reader struct {
	scan *bufio.Scanner
	line int
}

// NewReader returns a Reader over r.
func NewReader(r io.Reader) *Reader {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 0, 64*1024), MaxLineBytes)
	return &Reader{scan: scan}
}

// Next returns the next recorded event, io.EOF at the end of the recording, or
// the context error when ctx is done. Errors name the offending line.
func (r *Reader) Next(ctx context.Context) (domain.Event, error) {
	for {
		if err := ctx.Err(); err != nil {
			return domain.Event{}, err
		}
		if !r.scan.Scan() {
			if err := r.scan.Err(); err != nil {
				if errors.Is(err, bufio.ErrTooLong) {
					return domain.Event{}, fmt.Errorf("line %d: longer than %d bytes", r.line+1, MaxLineBytes)
				}
				return domain.Event{}, fmt.Errorf("read recording: %w", err)
			}
			return domain.Event{}, io.EOF
		}
		r.line++
		line := bytes.TrimSpace(r.scan.Bytes())
		if len(line) == 0 {
			continue
		}
		ev, err := parseLine(line)
		if err != nil {
			return domain.Event{}, fmt.Errorf("line %d: %w", r.line, err)
		}
		return ev, nil
	}
}

// Close implements the event source contract. The Reader does not own the
// underlying stream, so there is nothing to release.
func (r *Reader) Close() error {
	return nil
}

// errNotCanonical is returned for a line that parses but is not what a Writer
// would have written for the same event.
var errNotCanonical = errors.New("not in canonical form: a recording line must be exactly what `shellwatch record` writes")

// parseLine decodes one non-empty line.
//
// encoding/json is forgiving: it matches keys without regard to case, lets a
// repeated key override an earlier one, replaces invalid UTF-8 and accepts
// null for a string. Each of those would let two different lines mean the
// same event, or one line mean different things to different readers. So a
// line is accepted only if encoding the event it describes gives back the
// same bytes.
func parseLine(line []byte) (domain.Event, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var rec record
	if err := dec.Decode(&rec); err != nil {
		return domain.Event{}, fmt.Errorf("not a valid event: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return domain.Event{}, errors.New("unexpected data after the event")
	}
	ev, err := rec.toEvent()
	if err != nil {
		return domain.Event{}, err
	}
	canonical, err := eventLine(ev)
	if err != nil || !bytes.Equal(canonical, line) {
		return domain.Event{}, errNotCanonical
	}
	return ev, nil
}

// eventLine returns the canonical line of an event.
func eventLine(ev domain.Event) ([]byte, error) {
	rec, err := toRecord(ev)
	if err != nil {
		return nil, err
	}
	return canonicalLine(rec)
}
