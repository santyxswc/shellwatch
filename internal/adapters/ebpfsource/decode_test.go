//go:build linux && amd64

/*
 * @file decode_test.go
 * @brief Tests and fuzz target of the record decoder. They build records by hand, so they need no kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// testClock is a fixed conversion from boot time to wall-clock time.
var testClock = bootClock{offset: 1_000_000_000_000_000_000}

// fill copies the bytes of s into a C character array.
func fill(dst []int8, s string) {
	for i := 0; i < len(s) && i < len(dst); i++ {
		dst[i] = int8(s[i]) //nolint:gosec // reinterpreting a byte as a C char
	}
}

// wireExec returns an exec record as the kernel would fill it.
func wireExec(comm, filename string, flags uint32) shellwatchSwExecEvent {
	var rec shellwatchSwExecEvent
	rec.Hdr.TsNs = 123_456_789
	rec.Hdr.Kind = uint32(shellwatchSwEventKindSW_EVENT_EXEC)
	rec.Proc.Pid = 42
	rec.Proc.StartNs = 1000
	rec.Parent.Pid = 7
	rec.Parent.StartNs = 500
	rec.Uid = 1000
	rec.Euid = 0
	rec.Flags = flags
	fill(rec.Comm[:], comm)
	fill(rec.Filename[:], filename)
	return rec
}

// serialise returns the bytes of a record as they come out of the ring.
func serialise(tb testing.TB, rec shellwatchSwExecEvent) []byte {
	tb.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &rec); err != nil {
		tb.Fatalf("serialise record: %v", err)
	}
	if buf.Len() != execSize {
		tb.Fatalf("serialised %d bytes, want %d", buf.Len(), execSize)
	}
	return buf.Bytes()
}

// wantExec is the event that wireExec should decode to.
func wantExec(comm, filename string, truncated bool) domain.Event {
	return domain.Event{
		Kind:   domain.KindExec,
		BootNs: 123_456_789,
		Time:   time.Unix(0, 1_000_000_000_123_456_789).UTC(),
		Exec: &domain.Exec{
			Proc:              domain.ProcKey{PID: 42, StartNs: 1000},
			Parent:            domain.ProcKey{PID: 7, StartNs: 500},
			UID:               1000,
			EUID:              0,
			Comm:              comm,
			Filename:          filename,
			FilenameTruncated: truncated,
		},
	}
}

func TestDecodeExec(t *testing.T) {
	fullComm := strings.Repeat("c", 16)
	fullName := "/" + strings.Repeat("f", 255)
	high := "/tmp/\x80\xfe\xff\xc3\xa9"

	tests := []struct {
		name     string
		comm     string
		filename string
		flags    uint32
		extra    []byte
		trunc    bool
	}{
		{name: "normal", comm: "ls", filename: "/bin/ls"},
		{name: "empty strings"},
		{name: "truncated flag", comm: "ls", filename: "/bin/ls", flags: execFilenameTruncated, trunc: true},
		{name: "unrelated flag bits", comm: "ls", filename: "/bin/ls", flags: ^uint32(execFilenameTruncated)},
		{name: "fields without terminator", comm: fullComm, filename: fullName},
		{name: "bytes above 0x7f", comm: "\xff\x80", filename: high},
		{name: "extra trailing bytes", comm: "ls", filename: "/bin/ls", extra: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := serialise(t, wireExec(tt.comm, tt.filename, tt.flags))
			raw = append(raw, tt.extra...)

			got, err := decode(raw, testClock)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if want := wantExec(tt.comm, tt.filename, tt.trunc); !reflect.DeepEqual(got, want) {
				t.Errorf("event = %+v %+v\nwant    %+v %+v", got, got.Exec, want, want.Exec)
			}
		})
	}
}

func TestDecodeStopsAtTheTerminator(t *testing.T) {
	rec := wireExec("ls\x00junk", "/bin/ls\x00junk", 0)

	got, err := decode(serialise(t, rec), testClock)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Exec.Comm != "ls" || got.Exec.Filename != "/bin/ls" {
		t.Errorf("Comm, Filename = %q, %q", got.Exec.Comm, got.Exec.Filename)
	}
}

func TestDecodeRejects(t *testing.T) {
	valid := serialise(t, wireExec("ls", "/bin/ls", 0))
	unknown := func(kind uint32) []byte {
		raw := bytes.Clone(valid)
		binary.LittleEndian.PutUint32(raw[kindOffset:], kind)
		return raw
	}

	tests := []struct {
		name  string
		raw   []byte
		short bool
		text  string
	}{
		{name: "nil", raw: nil, short: true},
		{name: "one byte less than a header", raw: valid[:hdrSize-1], short: true},
		{name: "header only", raw: valid[:hdrSize], short: true},
		{name: "one byte less than an exec record", raw: valid[:execSize-1], short: true},
		{name: "kind none", raw: unknown(0), text: "unknown record kind 0"},
		{name: "kind past the last one", raw: unknown(2), text: "unknown record kind 2"},
		{name: "huge kind", raw: unknown(^uint32(0)), text: "unknown record kind 4294967295"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := decode(tt.raw, testClock)
			if err == nil {
				t.Fatalf("decode accepted the record: %+v", ev)
			}
			if tt.short && !errors.Is(err, errShortRecord) {
				t.Errorf("error = %v, want errShortRecord", err)
			}
			if !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error = %v, want it to contain %q", err, tt.text)
			}
		})
	}
}

func TestBootClockWall(t *testing.T) {
	tests := []struct {
		name   string
		offset int64
		bootNs uint64
		want   time.Time
	}{
		{name: "zero", want: time.Unix(0, 0).UTC()},
		{name: "offset only", offset: 5_000_000_000, want: time.Unix(5, 0).UTC()},
		{name: "offset plus reading", offset: 5_000_000_000, bootNs: 1_500_000_000, want: time.Unix(6, 500_000_000).UTC()},
		{name: "negative offset", offset: -1_000_000_000, bootNs: 3_000_000_000, want: time.Unix(2, 0).UTC()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bootClock{offset: tt.offset}.wall(tt.bootNs)
			if !got.Equal(tt.want) || got.Location() != time.UTC {
				t.Errorf("wall(%d) = %v, want %v", tt.bootNs, got, tt.want)
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	valid := serialise(f, wireExec("ls", "/bin/ls", execFilenameTruncated))
	full := serialise(f, wireExec(strings.Repeat("c", 16), strings.Repeat("\xff", 256), 0))
	f.Add([]byte(nil))
	f.Add(valid)
	f.Add(full)
	f.Add(valid[:hdrSize])
	f.Add(valid[:execSize-1])

	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := decode(raw, testClock)
		if err != nil {
			return
		}
		if ev.Kind != domain.KindExec || ev.Exec == nil {
			t.Fatalf("decoded an event without a payload: %+v", ev)
		}
		var rec shellwatchSwExecEvent
		for _, s := range []struct {
			name, value string
			max         int
		}{
			{"Comm", ev.Exec.Comm, len(rec.Comm)},
			{"Filename", ev.Exec.Filename, len(rec.Filename)},
		} {
			if strings.IndexByte(s.value, 0) >= 0 {
				t.Errorf("%s contains a NUL byte: %q", s.name, s.value)
			}
			if len(s.value) > s.max {
				t.Errorf("%s is %d bytes, more than its field of %d", s.name, len(s.value), s.max)
			}
		}
	})
}
