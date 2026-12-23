//go:build linux && amd64

/*
 * @file source.go
 * @brief Loads and attaches the kernel programs and serves their records as domain events.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// pollInterval bounds how long Next waits on the ring before it looks at its
// context again.
const pollInterval = 200 * time.Millisecond

// Options tunes the kernel side before it is loaded.
type Options struct {
	// RingBytes is the size of the event ring. Zero keeps the size compiled
	// into the object. The kernel wants a power of two that is a multiple of
	// the page size.
	RingBytes uint32
}

// Source is the live event source. It is not safe for concurrent use.
type Source struct {
	objs   shellwatchObjects
	links  []link.Link
	reader *ringbuf.Reader
	clock  bootClock
	record ringbuf.Record
	// undecodable counts ring records that did not parse. It should stay at
	// zero: both ends are built from the same header.
	undecodable uint64
}

// Open loads the programs into the running kernel and attaches them. The caller
// must Close the source to detach them.
func Open(opts Options) (*Source, error) {
	// Kernels before 5.11 account BPF memory against RLIMIT_MEMLOCK.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, wrapLoadError("lift the memlock limit", err)
	}

	clock, err := newBootClock()
	if err != nil {
		return nil, err
	}

	spec, err := loadShellwatch()
	if err != nil {
		return nil, fmt.Errorf("parse the embedded BPF object: %w", err)
	}
	if opts.RingBytes != 0 {
		spec.Maps[shellwatchMapSwEvents].MaxEntries = opts.RingBytes
	}

	s := &Source{clock: clock}
	if err := spec.LoadAndAssign(&s.objs, nil); err != nil {
		return nil, wrapLoadError("load the BPF programs", err)
	}

	exec, err := link.AttachTracing(link.TracingOptions{Program: s.objs.SwExec})
	if err != nil {
		_ = s.Close()
		return nil, wrapLoadError("attach to sched_process_exec", err)
	}
	s.links = append(s.links, exec)

	s.reader, err = ringbuf.NewReader(s.objs.SwEvents)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("open the event ring: %w", err)
	}
	return s, nil
}

// wrapLoadError adds what was being done to err and, when the kernel refused
// for lack of privileges, makes the result match ErrPrivileges.
func wrapLoadError(doing string, err error) error {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return fmt.Errorf("%s: %w (%w)", doing, ErrPrivileges, err)
	}
	var verr *ebpf.VerifierError
	if errors.As(err, &verr) {
		// The short form hides the log; the verifier's own words are what
		// tells why a kernel rejected a program.
		return fmt.Errorf("%s: %w\nverifier log:\n%s", doing, err, strings.Join(verr.Log, "\n"))
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// Next returns the next event the kernel reported. It returns the context
// error when ctx is done and io.EOF once the source is closed.
func (s *Source) Next(ctx context.Context) (domain.Event, error) {
	for {
		if err := ctx.Err(); err != nil {
			return domain.Event{}, err
		}
		s.reader.SetDeadline(time.Now().Add(pollInterval))
		err := s.reader.ReadInto(&s.record)
		switch {
		case err == nil:
		case errors.Is(err, os.ErrDeadlineExceeded):
			continue
		case errors.Is(err, ringbuf.ErrClosed):
			return domain.Event{}, io.EOF
		default:
			return domain.Event{}, fmt.Errorf("read the event ring: %w", err)
		}

		ev, err := decode(s.record.RawSample, s.clock)
		if err != nil {
			s.undecodable++
			continue
		}
		return ev, nil
	}
}

// Lost returns how many records the kernel dropped because the ring was full,
// by kind. Kinds that lost nothing are absent.
func (s *Source) Lost() (map[domain.Kind]uint64, error) {
	lost := make(map[domain.Kind]uint64)
	for wire, kind := range wireKinds {
		var perCPU []uint64
		if err := s.objs.SwLost.Lookup(uint32(wire), &perCPU); err != nil {
			return nil, fmt.Errorf("read the loss counter of %s events: %w", kind, err)
		}
		var total uint64
		for _, n := range perCPU {
			total += n
		}
		if total > 0 {
			lost[kind] = total
		}
	}
	return lost, nil
}

// Undecodable returns how many ring records were skipped because they did not
// parse.
func (s *Source) Undecodable() uint64 {
	return s.undecodable
}

// Close detaches the programs and releases the maps. It is safe to call on a
// partially opened source.
func (s *Source) Close() error {
	var errs []error
	if s.reader != nil {
		errs = append(errs, s.reader.Close())
	}
	for _, l := range s.links {
		errs = append(errs, l.Close())
	}
	s.links = nil
	errs = append(errs, s.objs.Close())
	return errors.Join(errs...)
}
