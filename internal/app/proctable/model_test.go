/*
 * @file model_test.go
 * @brief The table against a simulated process tree, with and without lost events.
 * @author Santiago Caicedo
 */

package proctable

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// simProc is the ground truth about one process.
type simProc struct {
	key     domain.ProcKey
	creator *simProc
	dead    bool
}

// sim is a process tree that behaves like a kernel's: pids are reused once
// free, start times strictly increase and orphans are handed to init.
type sim struct {
	rng   *rand.Rand
	clock uint64
	pids  uint32
	live  []*simProc // live[0] is init, which never exits
}

func newSim(seed uint64) *sim {
	s := &sim{rng: rand.New(rand.NewPCG(seed, 1))}
	s.pids = 4 + s.rng.Uint32N(30)
	s.live = []*simProc{{key: s.newKey(1)}}
	return s
}

func (s *sim) newKey(pid uint32) domain.ProcKey {
	s.clock++
	return key(pid, s.clock)
}

// parent is the parent the kernel reports, which changes when the creator dies.
func (s *sim) parent(p *simProc) domain.ProcKey {
	switch {
	case p.creator == nil:
		return domain.ProcKey{}
	case p.creator.dead:
		return s.live[0].key
	default:
		return p.creator.key
	}
}

func (s *sim) spawn() *simProc {
	var free []uint32
	for pid := uint32(2); pid <= s.pids; pid++ {
		if !slices.ContainsFunc(s.live, func(p *simProc) bool { return p.key.PID == pid }) {
			free = append(free, pid)
		}
	}
	if len(free) == 0 {
		return nil
	}
	p := &simProc{creator: s.live[s.rng.IntN(len(s.live))], key: s.newKey(free[s.rng.IntN(len(free))])}
	s.live = append(s.live, p)
	return p
}

// boot builds the tree that exists before the sensor starts and describes it
// in an arbitrary order.
func (s *sim) boot() []domain.Event {
	for range s.rng.IntN(8) {
		s.spawn()
	}
	var evs []domain.Event
	for _, i := range s.rng.Perm(len(s.live)) {
		evs = append(evs, snapEv(s.live[i].key, s.parent(s.live[i]), "/boot"))
	}
	return evs
}

// step does one thing and returns the event that reports it, with the process
// it shows to be alive, if any.
func (s *sim) step() (domain.Event, *simProc) {
	for {
		i := s.rng.IntN(len(s.live))
		switch r := s.rng.IntN(10); {
		case r < 4:
			if p := s.spawn(); p != nil {
				return forkEv(p.key, p.creator.key), p
			}
		case r < 6:
			p := s.live[i]
			return execEv(p.key, s.parent(p), "/bin/x", "x"), p
		case i > 0:
			p := s.live[i]
			p.dead = true
			s.live = slices.Delete(s.live, i, i+1)
			return exitEv(p.key, uint32(i)), nil
		}
	}
}

func (s *sim) lineage(p *simProc) []domain.ProcKey {
	var keys []domain.ProcKey
	for ; p != nil && len(keys) < maxLineage; p = p.creator {
		keys = append(keys, p.key)
	}
	return keys
}

// needed counts the live processes and their ancestors: what a table that saw
// everything has to hold, no more and no less.
func (s *sim) needed() int {
	seen := map[*simProc]bool{}
	for _, p := range s.live {
		for ; p != nil && !seen[p]; p = p.creator {
			seen[p] = true
		}
	}
	return len(seen)
}

func agree(t *testing.T, s *sim, tab *Table) {
	t.Helper()
	if tab.Alive() != len(s.live) || tab.Len() != s.needed() {
		t.Fatalf("Alive, Len = %d, %d, want %d, %d", tab.Alive(), tab.Len(), len(s.live), s.needed())
	}
	for _, p := range s.live {
		e, ok := tab.Get(p.key)
		if !ok || e.Exited {
			t.Fatalf("%v should be alive: held %t, %+v", p.key, ok, e)
		}
		var creator domain.ProcKey
		if p.creator != nil {
			creator = p.creator.key
		}
		// A process found by the snapshot had not lost its creator yet.
		if e.Parent != creator {
			t.Fatalf("%v: creator %v, want %v", p.key, e.Parent, creator)
		}
		if got, want := lineageKeys(tab, p.key), s.lineage(p); !slices.Equal(got, want) {
			t.Fatalf("%v: lineage %v, want %v", p.key, got, want)
		}
	}
}

func TestModel(t *testing.T) {
	histories := 400
	if testing.Short() {
		histories = 100
	}
	for seed := range uint64(histories) {
		s := newSim(seed)
		tab := New(Options{})
		for _, ev := range s.boot() {
			tab.Apply(ev)
		}
		agree(t, s, tab)
		for range 150 {
			ev, _ := s.step()
			tab.Apply(ev)
			agree(t, s, tab)
		}
		if st := tab.Stats(); st != (Stats{}) {
			t.Fatalf("seed %d: stats %+v from a faithful stream", seed, st)
		}
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

func TestModelWithLoss(t *testing.T) {
	histories := 400
	if testing.Short() {
		histories = 100
	}
	for seed := range uint64(histories) {
		s := newSim(seed)
		var opts Options
		if seed%2 == 1 {
			opts.MaxEntries = 1 + int(seed%23)
		}
		tab := New(opts)
		drop := rand.New(rand.NewPCG(seed, 2))
		for _, ev := range s.boot() {
			if drop.IntN(4) > 0 {
				tab.Apply(ev)
			}
		}
		for range 150 {
			ev, seen := s.step()
			if drop.IntN(4) == 0 {
				continue
			}
			tab.Apply(ev)
			checkInvariants(t, tab)
			if seen == nil {
				continue
			}
			if e, ok := tab.Get(seen.key); !ok || e.Exited {
				t.Fatalf("seed %d: %v was just seen: held %t, %+v", seed, seen.key, ok, e)
			}
		}
	}
}
