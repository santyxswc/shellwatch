/*
 * @file console_test.go
 * @brief Tests of the text output: the exact line, and that strings from the monitored system cannot reach the
 *        terminal unescaped.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// testZone is a fixed time zone, five hours behind UTC.
var testZone = time.FixedZone("test", -5*3600)

// execEvent returns an exec event with the given strings.
func execEvent(comm, filename string, truncated bool) domain.Event {
	return domain.Event{
		Kind: domain.KindExec,
		Time: time.Date(2026, 1, 2, 13, 4, 5, 123456789, time.UTC),
		Exec: &domain.Exec{
			Proc:              domain.ProcKey{PID: 42},
			Parent:            domain.ProcKey{PID: 7},
			UID:               1000,
			EUID:              0,
			Comm:              comm,
			Filename:          filename,
			FilenameTruncated: truncated,
		},
	}
}

func TestEmitLine(t *testing.T) {
	tests := []struct {
		name string
		ev   domain.Event
		want string
	}{
		{
			name: "exec",
			ev:   execEvent("ls", "/bin/ls", false),
			want: `08:04:05.123456 exec pid=42 ppid=7 uid=1000 euid=0 comm="ls" file="/bin/ls"` + "\n",
		},
		{
			name: "truncated",
			ev:   execEvent("ls", "/bin/l", true),
			want: `08:04:05.123456 exec pid=42 ppid=7 uid=1000 euid=0 comm="ls" file="/bin/l" (truncated)` + "\n",
		},
		{
			name: "kind without a format of its own",
			ev:   domain.Event{Kind: 200, Time: time.Date(2026, 1, 2, 13, 4, 5, 0, time.UTC)},
			want: "08:04:05.000000 kind(200)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := NewWriter(&buf, testZone).Emit(tt.ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			if got := buf.String(); got != tt.want {
				t.Errorf("line = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEmitEscapesHostileStrings(t *testing.T) {
	tests := []struct {
		name  string
		value string
		raw   string // what must not appear in the output
	}{
		{name: "ANSI escape sequence", value: "a\x1b[2J\x1b[31mb", raw: "\x1b"},
		{name: "newline", value: "a\n00:00:00 exec forged", raw: "\n00"},
		{name: "carriage return", value: "a\rforged", raw: "\r"},
		{name: "invalid UTF-8", value: "a\xff\xfe\x9bb", raw: "\x9b"},
		{name: "right-to-left override", value: "a\u202egpj.exe", raw: "\u202e"},
	}
	for _, tt := range tests {
		for field, ev := range map[string]domain.Event{
			"comm":     execEvent(tt.value, "/bin/ls", false),
			"filename": execEvent("ls", tt.value, false),
		} {
			t.Run(tt.name+" in "+field, func(t *testing.T) {
				var buf bytes.Buffer
				if err := NewWriter(&buf, time.UTC).Emit(ev); err != nil {
					t.Fatalf("Emit: %v", err)
				}
				got := buf.String()
				if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
					t.Fatalf("not exactly one line: %q", got)
				}
				body := strings.TrimSuffix(got, "\n")
				if strings.Contains(body, tt.raw) {
					t.Errorf("line %q contains the raw %q", body, tt.raw)
				}
				if !utf8.ValidString(body) {
					t.Errorf("line %q is not valid UTF-8", body)
				}
				if strings.ContainsAny(body, "\x1b\r\n\u202e") {
					t.Errorf("line %q contains a control or override character", body)
				}
			})
		}
	}
}

// failingWriter refuses every write.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestEmitErrors(t *testing.T) {
	broken := errors.New("closed pipe")
	if err := NewWriter(failingWriter{broken}, time.UTC).Emit(execEvent("ls", "/bin/ls", false)); !errors.Is(err, broken) {
		t.Errorf("error = %v, want %v", err, broken)
	}

	var buf bytes.Buffer
	if err := NewWriter(&buf, time.UTC).Emit(domain.Event{Kind: domain.KindExec}); err == nil {
		t.Error("an exec event without its payload was accepted")
	}
	if buf.Len() != 0 {
		t.Errorf("output = %q, want nothing", buf.String())
	}
}
