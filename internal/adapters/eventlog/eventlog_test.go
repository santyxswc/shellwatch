/*
 * @file eventlog_test.go
 * @brief Tests and fuzz target of the recording format: lossless round trips and a strict reader.
 * @author Santiago Caicedo
 */

package eventlog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// validLine is a complete recorded event.
const validLine = `{"v":1,"kind":"exec","boot_ns":1,"time":"2026-01-02T03:04:05Z",` +
	`"exec":{"proc":{"pid":2,"start_ns":3},"parent":{"pid":4,"start_ns":5},"uid":6,"euid":7,"comm":"ls","filename":"/bin/ls"}}`

// execEvent returns an exec event with the given strings.
func execEvent(comm, filename string) domain.Event {
	return domain.Event{
		Kind:   domain.KindExec,
		BootNs: 987_654_321,
		Time:   time.Date(2026, 1, 2, 3, 4, 5, 6789, time.UTC),
		Exec: &domain.Exec{
			Proc:     domain.ProcKey{PID: 42, StartNs: 1000},
			Parent:   domain.ProcKey{PID: 7, StartNs: 500},
			UID:      1000,
			EUID:     0,
			Comm:     comm,
			Filename: filename,
		},
	}
}

// readAll reads every event of a recording.
func readAll(data []byte) ([]domain.Event, error) {
	r := NewReader(bytes.NewReader(data))
	var events []domain.Event
	for {
		ev, err := r.Next(context.Background())
		if errors.Is(err, io.EOF) {
			return events, r.Close()
		}
		if err != nil {
			return events, err
		}
		events = append(events, ev)
	}
}

func TestRoundTrip(t *testing.T) {
	truncated := execEvent("ls", "/bin/ls")
	truncated.Exec.FilenameTruncated = true

	tests := []struct {
		name     string
		ev       domain.Event
		contains []string
	}{
		{name: "normal", ev: execEvent("ls", "/bin/ls"), contains: []string{`"comm":"ls"`, `"filename":"/bin/ls"`}},
		{name: "truncated", ev: truncated, contains: []string{`"filename_truncated":true`}},
		{name: "empty strings", ev: execEvent("", ""), contains: []string{`"comm":""`, `"filename":""`}},
		{
			name:     "not UTF-8",
			ev:       execEvent("\xff\xfe", "/tmp/\x80a\xc3"),
			contains: []string{`"comm":{"b64":"//4="}`, `"filename":{"b64":`},
		},
		// A recording is a log, not HTML: these stay readable.
		{name: "HTML characters", ev: execEvent("<&>", "/tmp/<a>&b"), contains: []string{`"comm":"<&>"`, `"filename":"/tmp/<a>&b"`}},
		{name: "control characters", ev: execEvent("a\nb\x00", "\x1b[2J\r\u2028\u202e")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewWriter(&buf).Emit(tt.ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			line := buf.String()
			if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
				t.Fatalf("not exactly one line: %q", line)
			}
			for _, want := range tt.contains {
				if !strings.Contains(line, want) {
					t.Errorf("line %q does not contain %q", line, want)
				}
			}

			got, err := readAll(buf.Bytes())
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			if len(got) != 1 || !reflect.DeepEqual(got[0], tt.ev) {
				t.Errorf("read back %+v, want %+v", got, tt.ev)
			}
		})
	}
}

func TestWriterNormalisesTimeToUTC(t *testing.T) {
	ev := execEvent("ls", "/bin/ls")
	ev.Time = ev.Time.In(time.FixedZone("test", 3600))

	var buf bytes.Buffer
	if err := NewWriter(&buf).Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if want := `"time":"2026-01-02T03:04:05.000006789Z"`; !strings.Contains(buf.String(), want) {
		t.Errorf("line %q does not contain %q", buf.String(), want)
	}
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriterErrors(t *testing.T) {
	broken := errors.New("disk full")
	noPayload := execEvent("", "")
	noPayload.Exec = nil

	tests := []struct {
		name string
		w    io.Writer
		ev   domain.Event
		is   error
	}{
		{name: "exec without payload", w: io.Discard, ev: noPayload},
		{name: "unknown kind", w: io.Discard, ev: domain.Event{Kind: 200}},
		{name: "underlying writer fails", w: failingWriter{broken}, ev: execEvent("ls", "/bin/ls"), is: broken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NewWriter(tt.w).Emit(tt.ev)
			if err == nil {
				t.Fatal("Emit reported no error")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.is)
			}
		})
	}
}

func TestReaderRejects(t *testing.T) {
	replace := func(old, repl string) string {
		if !strings.Contains(validLine, old) {
			t.Fatalf("test bug: %q is not in the valid line", old)
		}
		return strings.Replace(validLine, old, repl, 1)
	}

	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "unknown field", line: replace(`"v":1`, `"v":1,"extra":true`), want: "unknown field"},
		{name: "unknown field in exec", line: replace(`"uid":6`, `"uid":6,"gid":0`), want: "unknown field"},
		{name: "unknown field in text", line: replace(`"comm":"ls"`, `"comm":{"b64":"","x":1}`), want: "unknown field"},
		{name: "bad base64", line: replace(`"comm":"ls"`, `"comm":{"b64":"!!"}`), want: "decode b64"},
		{name: "text of a wrong type", line: replace(`"comm":"ls"`, `"comm":5`), want: "want a string"},
		{name: "wrong version", line: replace(`"v":1`, `"v":2`), want: "version 2 is not supported"},
		{name: "missing version", line: replace(`"v":1,`, ``), want: "version 0 is not supported"},
		{name: "unknown kind", line: replace(`"kind":"exec"`, `"kind":"fork"`), want: `unknown event kind "fork"`},
		{name: "no exec object", line: `{"v":1,"kind":"exec","boot_ns":1,"time":"2026-01-02T03:04:05Z"}`, want: `without its "exec" object`},
		{name: "second object", line: validLine + `{}`, want: "unexpected data after the event"},
		{name: "trailing garbage", line: validLine + ` x`, want: "unexpected data after the event"},
		{name: "truncated JSON", line: validLine[:len(validLine)-1], want: "not a valid event"},
		{name: "not JSON", line: "hello", want: "not a valid event"},
		{name: "too long", line: strings.Repeat("a", MaxLineBytes+1), want: "longer than"},

		// Lines encoding/json would accept, each a second spelling of an event
		// or a line two readers could understand differently.
		{name: "repeated key", line: replace(`"uid":6`, `"uid":6,"uid":0`), want: "not in canonical form"},
		{name: "key in another case", line: replace(`"uid":6`, `"UID":6`), want: "not in canonical form"},
		{name: "keys in another order", line: replace(`"uid":6,"euid":7`, `"euid":7,"uid":6`), want: "not in canonical form"},
		{name: "null for a string", line: replace(`"comm":"ls"`, `"comm":null`), want: "not in canonical form"},
		{name: "missing string", line: replace(`"comm":"ls",`, ``), want: "not in canonical form"},
		{name: "raw invalid UTF-8", line: replace(`"comm":"ls"`, "\"comm\":\"l\xff\""), want: "not in canonical form"},
		{name: "needless escape", line: replace(`"comm":"ls"`, `"comm":"l\u0073"`), want: "not in canonical form"},
		{name: "raw character outside ASCII", line: replace(`"comm":"ls"`, "\"comm\":\"l\u00e9\""), want: "not in canonical form"},
		{name: "escape in upper case", line: replace(`"comm":"ls"`, `"comm":"l\u00E9"`), want: "not in canonical form"},
		{name: "half a surrogate pair", line: replace(`"comm":"ls"`, `"comm":"l\ud83d"`), want: "not in canonical form"},
		{name: "base64 for valid UTF-8", line: replace(`"comm":"ls"`, `"comm":{"b64":"bHM="}`), want: "not in canonical form"},
		{name: "base64 with stray bits", line: replace(`"comm":"ls"`, `"comm":{"b64":"//5="}`), want: "not in canonical form"},
		{name: "space between tokens", line: replace(`"v":1`, `"v": 1`), want: "not in canonical form"},
		{name: "time with an offset", line: replace(`05Z`, `05+00:00`), want: "not in canonical form"},
		{name: "time with trailing zeros", line: replace(`05Z`, `05.100Z`), want: "not in canonical form"},
		{name: "time that cannot be written in UTC", line: replace(`2026-01-02T03:04:05Z`, `0000-01-01T00:00:00+01:00`), want: "not in canonical form"},
		{name: "explicit false", line: replace(`"filename":"/bin/ls"`, `"filename":"/bin/ls","filename_truncated":false`), want: "not in canonical form"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The bad line is the third: a good one and a blank one precede it.
			got, err := readAll([]byte(validLine + "\n\n" + tt.line + "\n"))
			if err == nil {
				t.Fatalf("the line was accepted: %d events", len(got))
			}
			if len(got) != 1 {
				t.Errorf("read %d events before the error, want 1", len(got))
			}
			if !strings.Contains(err.Error(), "line 3:") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want line 3 and %q", err, tt.want)
			}
		})
	}
}

// TestCanonicalFormIsPinned fixes the exact bytes of a line with awkward
// content. The reader accepts only what the writer produces, so a change in
// how the encoder spells a character would make old recordings unreadable;
// this test makes such a change visible.
func TestCanonicalFormIsPinned(t *testing.T) {
	ev := execEvent("a\tb\n\x00\x7f", "/tmp/\x1b[2J\r\b\f\"\\<&>\u00e9\u009b\u2028\u202e\U0001f600")
	ev.Exec.FilenameTruncated = true
	const want = `{"v":1,"kind":"exec","boot_ns":987654321,"time":"2026-01-02T03:04:05.000006789Z",` +
		`"exec":{"proc":{"pid":42,"start_ns":1000},"parent":{"pid":7,"start_ns":500},"uid":1000,"euid":0,` +
		`"comm":"a\tb\n\u0000\u007f",` +
		`"filename":"/tmp/\u001b[2J\r\u0008\u000c\"\\<&>\u00e9\u009b\u2028\u202e\ud83d\ude00","filename_truncated":true}}` + "\n"

	var buf bytes.Buffer
	if err := NewWriter(&buf).Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if got := buf.String(); got != want {
		t.Errorf("line changed:\n got %s\nwant %s", got, want)
	}
	if _, err := readAll([]byte(want)); err != nil {
		t.Errorf("the pinned line is rejected: %v", err)
	}
}

func TestReaderSkipsBlankLines(t *testing.T) {
	got, err := readAll([]byte("\n  \n\t\n" + validLine + "\r\n\n" + validLine + "\n\n"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("read %d events, want 2", len(got))
	}
}

// brokenReader fails every read.
type brokenReader struct{ err error }

func (r brokenReader) Read([]byte) (int, error) { return 0, r.err }

func TestReaderWrapsReadErrors(t *testing.T) {
	broken := errors.New("broken pipe")

	_, err := NewReader(brokenReader{broken}).Next(context.Background())
	if !errors.Is(err, broken) {
		t.Errorf("error = %v, want it to wrap %v", err, broken)
	}
}

func TestReaderCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := NewReader(strings.NewReader(validLine)).Next(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func FuzzReader(f *testing.F) {
	f.Add([]byte(validLine + "\n"))
	f.Add([]byte("\n \n" + validLine + "\n" + validLine))
	f.Add([]byte(strings.Replace(validLine, `"ls"`, `{"b64":"//4="}`, 1)))
	f.Add([]byte(strings.Replace(validLine, `"ls"`, `null`, 1)))
	f.Add([]byte(strings.Replace(validLine, `05Z`, `05.123456789+05:30`, 1)))
	f.Add([]byte("{}"))

	f.Fuzz(func(t *testing.T, data []byte) {
		events, _ := readAll(data)
		for _, ev := range events {
			var buf bytes.Buffer
			if err := NewWriter(&buf).Emit(ev); err != nil {
				t.Fatalf("cannot re-encode %+v: %v", ev, err)
			}
			for _, c := range bytes.TrimSuffix(buf.Bytes(), []byte("\n")) {
				if c < 0x20 || c > 0x7e {
					t.Fatalf("the line %q holds a byte that is not printable ASCII", buf.String())
				}
			}
			// Every accepted line is the canonical one, so the event must be
			// found in the input exactly as the writer spells it.
			if !bytes.Contains(data, bytes.TrimSuffix(buf.Bytes(), []byte("\n"))) {
				t.Fatalf("accepted an event whose canonical line %q is not in the input", buf.String())
			}
			again, err := readAll(buf.Bytes())
			if err != nil {
				t.Fatalf("cannot parse %q again: %v", buf.String(), err)
			}
			if len(again) != 1 || !reflect.DeepEqual(again[0], ev) {
				t.Fatalf("round trip changed the event: %+v, then %+v", ev, again)
			}
		}
	})
}
