//go:build linux && amd64

/*
 * @file decode.go
 * @brief Turns the raw records of the ring buffer into domain events. Pure code: it is tested and fuzzed
 *        without a kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// Layout facts taken from the generated types, so they cannot drift from the C
// header.
const (
	hdrSize    = int(unsafe.Sizeof(shellwatchSwExecEvent{}.Hdr))
	kindOffset = int(unsafe.Offsetof(shellwatchSwExecEvent{}.Hdr.Kind))
	execSize   = int(unsafe.Sizeof(shellwatchSwExecEvent{}))
)

// execFilenameTruncated mirrors SW_EXEC_FILENAME_TRUNCATED in bpf/events.h.
const execFilenameTruncated = 1 << 0

// wireKinds maps the kinds of the wire format to the domain ones.
var wireKinds = map[shellwatchSwEventKind]domain.Kind{
	shellwatchSwEventKindSW_EVENT_EXEC: domain.KindExec,
}

// errShortRecord is returned for a record smaller than its kind requires.
var errShortRecord = errors.New("record is shorter than its kind requires")

// bootClock converts kernel CLOCK_BOOTTIME readings to wall-clock time.
type bootClock struct {
	// offset is what has to be added to a boot-time reading, in nanoseconds,
	// to obtain Unix time.
	offset int64
}

// newBootClock samples both clocks once. Later adjustments of the wall clock
// are not followed; events are ordered by their boot-time reading anyway.
func newBootClock() (bootClock, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return bootClock{}, fmt.Errorf("read CLOCK_BOOTTIME: %w", err)
	}
	return bootClock{offset: time.Now().UnixNano() - ts.Nano()}, nil
}

// wall returns the wall-clock time of a boot-time reading.
func (c bootClock) wall(bootNs uint64) time.Time {
	return time.Unix(0, int64(bootNs)+c.offset).UTC() //nolint:gosec // nanoseconds since boot fit in int64 for centuries
}

// decode parses one ring record. The bytes come from the kernel programs of
// this same build, but they are still checked: a malformed record must never
// take the sensor down.
func decode(raw []byte, clock bootClock) (domain.Event, error) {
	if len(raw) < hdrSize {
		return domain.Event{}, errShortRecord
	}
	wire := shellwatchSwEventKind(binary.LittleEndian.Uint32(raw[kindOffset:]))
	kind, ok := wireKinds[wire]
	if !ok {
		return domain.Event{}, fmt.Errorf("unknown record kind %d", wire)
	}

	switch kind {
	case domain.KindExec:
		return decodeExec(raw, clock)
	default:
		return domain.Event{}, fmt.Errorf("no decoder for %s records", kind)
	}
}

// decodeExec parses an exec record.
func decodeExec(raw []byte, clock bootClock) (domain.Event, error) {
	if len(raw) < execSize {
		return domain.Event{}, errShortRecord
	}
	var rec shellwatchSwExecEvent
	if err := binary.Read(bytes.NewReader(raw[:execSize]), binary.LittleEndian, &rec); err != nil {
		return domain.Event{}, fmt.Errorf("decode exec record: %w", err)
	}
	return domain.Event{
		Kind:   domain.KindExec,
		BootNs: rec.Hdr.TsNs,
		Time:   clock.wall(rec.Hdr.TsNs),
		Exec: &domain.Exec{
			Proc:              domain.ProcKey{PID: rec.Proc.Pid, StartNs: rec.Proc.StartNs},
			Parent:            domain.ProcKey{PID: rec.Parent.Pid, StartNs: rec.Parent.StartNs},
			UID:               rec.Uid,
			EUID:              rec.Euid,
			Comm:              cString(rec.Comm[:]),
			Filename:          cString(rec.Filename[:]),
			FilenameTruncated: rec.Flags&execFilenameTruncated != 0,
		},
	}, nil
}

// cString returns the bytes of a C string up to its terminator, or all of them
// when there is none.
func cString(chars []int8) string {
	n := 0
	for n < len(chars) && chars[n] != 0 {
		n++
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(chars[i]) //nolint:gosec // reinterpreting a C char, not a numeric conversion
	}
	return string(out)
}
