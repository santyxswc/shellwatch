//go:build linux && (amd64 || arm64)

/*
 * @file holders.go
 * @brief Answers questions about who holds a file by running the file iterator, and serves each answer as an
 *        event.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// holdingSize is the size of one record of the file iterator.
const holdingSize = int(unsafe.Sizeof(shellwatchSwHolding{}))

// Bounds of what is asked and answered. They exist because both are decided
// by what runs on the watched machine.
const (
	// maxPending is the number of questions that can wait for their time.
	maxPending = 64
	// maxWanted is the number of files, and of processes, one question can
	// name: the size of the maps the iterator looks them up in.
	maxWanted = 1024
	// maxHeld is the number of open files one answer carries.
	maxHeld = 4096
)

// Ask queues a question. Its answer comes out of Next as a Holdings event,
// before anything else that is waiting in the ring, once the time the question
// names has come.
//
// A question that does not fit in the queue is dropped and counted: the one
// who asks cannot be made to wait, and Unasked tells that it happened.
func (s *Source) Ask(q domain.Question) {
	if len(s.pending) >= maxPending {
		s.unasked++
		return
	}
	s.pending = append(s.pending, q)
}

// Unasked returns how many questions were dropped because too many were
// waiting.
func (s *Source) Unasked() uint64 {
	return s.unasked
}

// answerDue answers the oldest question whose time has come, if there is one.
func (s *Source) answerDue() (domain.Event, bool, error) {
	if len(s.pending) == 0 {
		return domain.Event{}, false, nil
	}
	now, err := bootNow()
	if err != nil {
		return domain.Event{}, false, err
	}
	for i, q := range s.pending {
		if q.NotBefore > now {
			continue
		}
		s.pending = slices.Delete(s.pending, i, i+1)
		ev, err := s.answer(q, now)
		return ev, err == nil, err
	}
	return domain.Event{}, false, nil
}

// untilDue returns how long Next may wait on the ring: until the next
// question is due, and never longer than limit.
func (s *Source) untilDue(limit time.Duration) time.Duration {
	if len(s.pending) == 0 {
		return limit
	}
	now, err := bootNow()
	if err != nil {
		return limit
	}
	for _, q := range s.pending {
		if q.NotBefore <= now {
			return 0
		}
		limit = min(limit, time.Duration(q.NotBefore-now)) //nolint:gosec // the difference of two readings of one clock
	}
	return limit
}

// answer reads the tables of open files for one question. The event is dated
// when the reading starts: what it says was true at some instant after that.
func (s *Source) answer(q domain.Question, now uint64) (domain.Event, error) {
	ev := s.clock.event(domain.KindHoldings, now)
	ev.Holdings = &domain.Holdings{Files: q.Files, Procs: q.Procs}
	if len(q.Files) == 0 && len(q.Procs) == 0 {
		return ev, nil
	}
	fit, err := s.want(q)
	if err != nil {
		return domain.Event{}, err
	}

	rd, err := s.holders.Open()
	if err != nil {
		return domain.Event{}, fmt.Errorf("open the file iterator: %w", err)
	}
	defer rd.Close() //nolint:errcheck // read-only
	// One record more than an answer carries is read, to know there was more.
	raw, err := io.ReadAll(io.LimitReader(rd, int64((maxHeld+1)*holdingSize)))
	if err != nil {
		return domain.Event{}, fmt.Errorf("read the file iterator: %w", err)
	}
	raw = raw[:len(raw)-len(raw)%holdingSize]

	h := ev.Holdings
	h.Truncated = !fit || len(raw) > maxHeld*holdingSize
	h.Held = make([]domain.Holding, 0, min(len(raw)/holdingSize, maxHeld))
	for ; len(raw) > 0 && len(h.Held) < maxHeld; raw = raw[holdingSize:] {
		var rec shellwatchSwHolding
		if err := read(raw, &rec); err != nil {
			return domain.Event{}, err
		}
		h.Held = append(h.Held, holding(&rec))
	}
	return ev, nil
}

// want replaces what the iterator looks for with what a question names. It
// reports whether all of it fitted.
func (s *Source) want(q domain.Question) (bool, error) {
	for _, old := range s.wantedFiles {
		if err := s.objs.SwWantedFiles.Delete(old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, fmt.Errorf("clear the wanted files: %w", err)
		}
	}
	for _, old := range s.wantedProcs {
		if err := s.objs.SwWantedProcs.Delete(old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, fmt.Errorf("clear the wanted processes: %w", err)
		}
	}
	s.wantedFiles, s.wantedProcs = s.wantedFiles[:0], s.wantedProcs[:0]

	fit := len(q.Files) <= maxWanted && len(q.Procs) <= maxWanted
	for _, f := range q.Files[:min(len(q.Files), maxWanted)] {
		key := shellwatchSwFileId{Ino: f.Ino, Dev: f.Dev}
		if err := s.objs.SwWantedFiles.Put(key, uint8(1)); err != nil {
			return false, fmt.Errorf("name a wanted file: %w", err)
		}
		s.wantedFiles = append(s.wantedFiles, key)
	}
	for _, p := range q.Procs[:min(len(q.Procs), maxWanted)] {
		if err := s.objs.SwWantedProcs.Put(p.PID, uint8(1)); err != nil {
			return false, fmt.Errorf("name a wanted process: %w", err)
		}
		s.wantedProcs = append(s.wantedProcs, p.PID)
	}
	return fit, nil
}

// holding converts one record of the file iterator.
func holding(rec *shellwatchSwHolding) domain.Holding {
	return domain.Holding{
		Proc:       procKey(rec.Proc),
		FD:         rec.Fd,
		Descriptor: descriptor(&rec.File),
		Peer:       domain.FileID{Dev: rec.Peer.Dev, Ino: rec.Peer.Ino},
	}
}
