/*
 * @file invariants_test.go
 * @brief What must hold after any sequence of events, however hostile.
 * @author Santiago Caicedo
 */

package proctable

import (
	"maps"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// checkInvariants checks the promises of the table and that its indexes agree
// with its entries.
func checkInvariants(tb testing.TB, t *Table) {
	tb.Helper()
	if t.Alive() > t.Len() || t.Len() > t.maxEntries {
		tb.Fatalf("Alive %d, Len %d, bound %d", t.Alive(), t.Len(), t.maxEntries)
	}
	if len(t.groups.byID) > t.groups.limit {
		tb.Fatalf("%d groups, bound %d", len(t.groups.byID), t.groups.limit)
	}

	children := map[domain.ProcKey]int{}
	members := map[uint64]int{}
	pids := map[uint32]bool{}
	for k, n := range t.nodes {
		if countsAsChild(&n.proc) {
			children[n.proc.Parent]++
		}
		if n.proc.CgroupID != 0 {
			members[n.proc.CgroupID]++
		}
		e, ok := t.Get(k)
		if !ok || e.Key != k {
			tb.Fatalf("Get(%v) = %+v, %t", k, e, ok)
		}
		want := &t.alive
		if e.Exited {
			want = &t.dead
		} else {
			if pids[k.PID] {
				tb.Fatalf("two alive entries with pid %d", k.PID)
			}
			pids[k.PID] = true
			if t.live[k.PID] != n {
				tb.Fatalf("%v is alive and not indexed", k)
			}
		}
		if n.queued.in != want {
			tb.Fatalf("%v is in the wrong queue", k)
		}
		checkLineage(tb, t, k)
	}
	if len(pids) != t.Alive() {
		tb.Fatalf("Alive %d, %d alive entries", t.Alive(), len(pids))
	}
	for k, n := range t.nodes {
		if n.exited && children[k] == 0 {
			tb.Fatalf("exited %v has no held child", k)
		}
	}
	if !maps.Equal(children, t.children) || !maps.Equal(members, t.groups.members) {
		tb.Fatalf("counts: children %v want %v, members %v want %v", t.children, children, t.groups.members, members)
	}
	queued := 0
	for _, q := range []*queue[*node]{&t.alive, &t.dead} {
		for it := q.front; it != nil; it = it.next {
			queued++
		}
	}
	grouped := 0
	for _, q := range []*queue[*group]{&t.groups.removed, &t.groups.idle, &t.groups.occupied} {
		for it := q.front; it != nil; it = it.next {
			grouped++
		}
	}
	if queued != t.Len() || grouped != len(t.groups.byID) {
		tb.Fatalf("queued %d of %d entries, %d of %d groups", queued, t.Len(), grouped, len(t.groups.byID))
	}
}

func checkLineage(tb testing.TB, t *Table, k domain.ProcKey) {
	tb.Helper()
	line := t.Lineage(k)
	if len(line) == 0 || len(line) > maxLineage || line[0].Key != k {
		tb.Fatalf("Lineage(%v) has %d entries", k, len(line))
	}
	seen := map[domain.ProcKey]bool{}
	for i, e := range line {
		if seen[e.Key] {
			tb.Fatalf("Lineage(%v) repeats %v", k, e.Key)
		}
		seen[e.Key] = true
		if i > 0 && line[i-1].Parent != e.Key {
			tb.Fatalf("Lineage(%v): %v did not create %v", k, e.Key, line[i-1].Key)
		}
	}
}

// decoder turns bytes into events drawn from a universe small enough for keys,
// pids and groups to collide all the time.
type decoder struct{ data []byte }

func (d *decoder) next(n int) int {
	if len(d.data) == 0 {
		return 0
	}
	v := int(d.data[0]) % n
	d.data = d.data[1:]
	return v
}

func (d *decoder) key() domain.ProcKey {
	// Includes the zero key and keys with pid 0.
	return domain.ProcKey{PID: uint32(d.next(5)), StartNs: uint64(d.next(5))}
}

func (d *decoder) process() domain.Process {
	return domain.Process{Key: d.key(), Parent: d.key(), CgroupID: uint64(d.next(5))}
}

func (d *decoder) event() domain.Event {
	paths := []string{"", "/", "/bin/sh", "rel", "/docker/" + strings.Repeat("a", 64)}
	ev := domain.Event{Kind: domain.Kind(d.next(int(domain.KindHelpers) + 1)), BootNs: uint64(d.next(256))}
	if d.next(16) == 0 {
		return ev // no payload
	}
	switch ev.Kind {
	case domain.KindExec:
		ev.Exec = &domain.Exec{Process: d.process(), Filename: paths[d.next(len(paths))], Args: []string{paths[d.next(len(paths))]}}
	case domain.KindFork:
		ev.Fork = &domain.Fork{Process: d.process()}
	case domain.KindExit:
		ev.Exit = &domain.Exit{Proc: d.key(), Code: uint32(d.next(256))}
	case domain.KindSnapshot:
		ev.Snapshot = &domain.Snapshot{Process: d.process(), ExePath: paths[d.next(len(paths))]}
	case domain.KindCgroup:
		ev.Cgroup = &domain.Cgroup{ID: uint64(d.next(7)), Path: paths[d.next(len(paths))], PathTruncated: d.next(2) == 1}
	case domain.KindCgroupGone:
		ev.CgroupGone = &domain.CgroupGone{ID: uint64(d.next(7))}
	case domain.KindLoss:
		ev.Loss = &domain.Loss{}
	case domain.KindCreds:
		ids := []uint32{0, 1000}
		ev.Creds = &domain.Creds{
			Process: d.process(),
			Old:     domain.Cred{UID: ids[d.next(2)], EUID: ids[d.next(2)]},
			New:     domain.Cred{UID: ids[d.next(2)], EUID: ids[d.next(2)]},
			Found:   d.next(2) == 1,
			InPlace: d.next(2) == 1,
		}
	case domain.KindCode:
		ev.Code = &domain.Code{Process: d.process()}
	case domain.KindHelpers:
		ev.Helpers = &domain.Helpers{Paths: []string{paths[d.next(len(paths))]}}
	}
	return ev
}

// observable is everything a reader can learn about the processes. The
// counters are left out: an event seen twice is rightly counted twice.
func observable(t *Table) any {
	entries := map[domain.ProcKey]Entry{}
	lines := map[domain.ProcKey][]Entry{}
	for k := range t.nodes {
		entries[k], _ = t.Get(k)
		lines[k] = t.Lineage(k)
	}
	return []any{t.Len(), t.Alive(), entries, lines, t.Stats().LastLossNs}
}

// drive applies the events that data describes to a table, and to a second one
// that sees each event twice, checking both after every step.
func drive(tb testing.TB, data []byte) {
	tb.Helper()
	d := &decoder{data: data}
	opts := Options{MaxEntries: 1 + d.next(12), MaxCgroups: 1 + d.next(4)}
	once, twice := New(opts), New(opts)
	for len(d.data) > 0 {
		ev := d.event()
		once.Apply(ev)
		twice.Apply(ev)
		twice.Apply(ev)
		checkInvariants(tb, once)
		checkInvariants(tb, twice)
		if a, b := observable(once), observable(twice); !reflect.DeepEqual(a, b) {
			tb.Fatalf("applying %v twice differs: %+v\nonce  %+v\ntwice %+v", ev.Kind, ev, a, b)
		}
	}
}

func randomBytes(rng *rand.Rand, n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	return data
}

func TestArbitrarySequences(t *testing.T) {
	sequences := 60
	if testing.Short() {
		sequences = 15
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for range sequences {
		drive(t, randomBytes(rng, 1200))
	}
}

func FuzzApply(f *testing.F) {
	rng := rand.New(rand.NewPCG(5, 6))
	for range 16 {
		f.Add(randomBytes(rng, 300))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		drive(t, data[:min(len(data), 4096)])
	})
}
