/*
 * @file table_test.go
 * @brief Unit tests of every rule of the process table.
 * @author Santiago Caicedo
 */

package proctable

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

func key(pid uint32, start uint64) domain.ProcKey { return domain.ProcKey{PID: pid, StartNs: start} }

var (
	initKey = key(1, 1)
	shKey   = key(10, 100)
	kidKey  = key(11, 110)
	grdKey  = key(12, 120)
)

func proc(k, parent domain.ProcKey) domain.Process { return domain.Process{Key: k, Parent: parent} }

func forkEv(k, parent domain.ProcKey) domain.Event {
	return domain.Event{Kind: domain.KindFork, Fork: &domain.Fork{Process: proc(k, parent)}}
}

func execEv(k, parent domain.ProcKey, file string, args ...string) domain.Event {
	return domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: proc(k, parent), Filename: file, Args: args}}
}

func exitEv(k domain.ProcKey, code uint32) domain.Event {
	return domain.Event{Kind: domain.KindExit, Exit: &domain.Exit{Proc: k, Code: code}}
}

func snapEv(k, parent domain.ProcKey, exe string) domain.Event {
	return domain.Event{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{Process: proc(k, parent), ExePath: exe}}
}

func cgroupEv(id uint64, p string) domain.Event {
	return domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: id, Path: p}}
}

func goneEv(id uint64) domain.Event {
	return domain.Event{Kind: domain.KindCgroupGone, CgroupGone: &domain.CgroupGone{ID: id}}
}

// inGroup moves the process of a fork or exec event into a control group.
func inGroup(ev domain.Event, id uint64) domain.Event {
	if ev.Fork != nil {
		ev.Fork.CgroupID = id
	}
	if ev.Exec != nil {
		ev.Exec.CgroupID = id
	}
	return ev
}

func run(opts Options, evs ...domain.Event) *Table {
	t := New(opts)
	for _, ev := range evs {
		t.Apply(ev)
	}
	return t
}

func must(tb testing.TB, t *Table, k domain.ProcKey) Entry {
	tb.Helper()
	e, ok := t.Get(k)
	if !ok {
		tb.Fatalf("%v is not held", k)
	}
	return e
}

func lineageKeys(t *Table, k domain.ProcKey) []domain.ProcKey {
	var keys []domain.ProcKey
	for _, e := range t.Lineage(k) {
		keys = append(keys, e.Key)
	}
	return keys
}

func TestRules(t *testing.T) {
	gone := func(k domain.ProcKey) func(*testing.T, *Table) {
		return func(t *testing.T, tab *Table) {
			if _, ok := tab.Get(k); ok {
				t.Errorf("%v is still held", k)
			}
		}
	}
	size := func(length, alive int) func(*testing.T, *Table) {
		return func(t *testing.T, tab *Table) {
			if tab.Len() != length || tab.Alive() != alive {
				t.Errorf("Len, Alive = %d, %d, want %d, %d", tab.Len(), tab.Alive(), length, alive)
			}
		}
	}
	stats := func(want Stats) func(*testing.T, *Table) {
		return func(t *testing.T, tab *Table) {
			if got := tab.Stats(); got != want {
				t.Errorf("Stats = %+v, want %+v", got, want)
			}
		}
	}
	shell := execEv(shKey, initKey, "/bin/sh", "sh", "-i")

	tests := []struct {
		name   string
		opts   Options
		events []domain.Event
		checks []func(*testing.T, *Table)
	}{
		{
			name:   "fork inherits the display facts of its creator",
			events: []domain.Event{shell, forkEv(kidKey, shKey)},
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				e := must(t, tab, kidKey)
				if e.Origin != OriginFork || e.Filename != "/bin/sh" || e.ExePath != "/bin/sh" || !slices.Equal(e.Args, []string{"sh", "-i"}) || e.Parent != shKey {
					t.Errorf("child = %+v", e)
				}
			}},
		},
		{
			name:   "fork of a held key changes nothing",
			events: []domain.Event{shell, forkEv(shKey, kidKey)},
			checks: []func(*testing.T, *Table){size(1, 1), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); e.Parent != initKey || e.Origin != OriginExec || e.Filename != "/bin/sh" {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name:   "exec updates the facts but not the creator",
			events: []domain.Event{forkEv(shKey, kidKey), execEv(shKey, initKey, "./x", "x")},
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				e := must(t, tab, shKey)
				if e.Parent != kidKey || e.Origin != OriginFork || e.Filename != "./x" || e.ExePath != "" {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name: "a truncated file name is not a path to show",
			events: []domain.Event{{Kind: domain.KindExec, Exec: &domain.Exec{
				Process: proc(shKey, initKey), Filename: "/usr/bin/pyth", FilenameTruncated: true,
			}}},
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); e.ExePath != "" || e.Filename != "/usr/bin/pyth" {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name:   "snapshot creates once",
			events: []domain.Event{snapEv(shKey, initKey, "/bin/bash"), snapEv(shKey, kidKey, "/bin/zsh")},
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); e.Origin != OriginSnapshot || e.ExePath != "/bin/bash" || e.Parent != initKey {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name:   "exit without children drops the entry",
			events: []domain.Event{shell, exitEv(shKey, 0)},
			checks: []func(*testing.T, *Table){size(0, 0), gone(shKey)},
		},
		{
			name:   "exit of a creator keeps it with its code",
			events: []domain.Event{shell, forkEv(kidKey, shKey), exitEv(shKey, 0x100)},
			checks: []func(*testing.T, *Table){size(2, 1), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); !e.Exited || e.ExitCode != 0x100 {
					t.Errorf("entry = %+v", e)
				}
				if got := lineageKeys(tab, kidKey); !slices.Equal(got, []domain.ProcKey{kidKey, shKey}) {
					t.Errorf("lineage = %v", got)
				}
			}},
		},
		{
			name: "the last child takes its exited ancestors with it",
			events: []domain.Event{
				shell, forkEv(kidKey, shKey), forkEv(grdKey, kidKey),
				exitEv(shKey, 0), exitEv(kidKey, 0), exitEv(grdKey, 0),
			},
			checks: []func(*testing.T, *Table){size(0, 0)},
		},
		{
			name:   "a child reported before its parent still explains it",
			events: []domain.Event{snapEv(kidKey, shKey, ""), snapEv(shKey, initKey, ""), exitEv(shKey, 0)},
			checks: []func(*testing.T, *Table){size(2, 1)},
		},
		{
			name:   "unknown exit only counts",
			events: []domain.Event{exitEv(shKey, 0)},
			checks: []func(*testing.T, *Table){size(0, 0), stats(Stats{UnknownExits: 1})},
		},
		{
			name:   "a reused pid retires the older process",
			events: []domain.Event{shell, forkEv(kidKey, shKey), forkEv(key(10, 500), initKey)},
			checks: []func(*testing.T, *Table){size(3, 2), stats(Stats{MissedExits: 1}), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); !e.Exited || e.ExitCode != 0 {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name:   "a late exit gives the code of a retired process",
			events: []domain.Event{shell, forkEv(kidKey, shKey), forkEv(key(10, 500), initKey), exitEv(shKey, 9), exitEv(shKey, 11)},
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); e.ExitCode != 9 {
					t.Errorf("code = %d, want 9", e.ExitCode)
				}
			}},
		},
		{
			name:   "an older process arriving late is not kept without children",
			events: []domain.Event{forkEv(key(10, 500), initKey), shell},
			checks: []func(*testing.T, *Table){size(1, 1), gone(shKey), stats(Stats{MissedExits: 1})},
		},
		{
			name:   "an older process arriving late is recorded as exited for its children",
			events: []domain.Event{forkEv(key(10, 500), initKey), forkEv(kidKey, shKey), shell},
			checks: []func(*testing.T, *Table){size(3, 2), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); !e.Exited {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name:   "exec retires an older holder of the pid",
			events: []domain.Event{forkEv(kidKey, shKey), forkEv(shKey, initKey), forkEv(key(10, 500), kidKey), execEv(key(10, 900), initKey, "/a")},
			checks: []func(*testing.T, *Table){size(3, 2), gone(key(10, 500)), stats(Stats{MissedExits: 2})},
		},
		{
			name:   "exec does not revive an exited process",
			events: []domain.Event{shell, forkEv(kidKey, shKey), exitEv(shKey, 0), execEv(shKey, initKey, "/b")},
			checks: []func(*testing.T, *Table){size(2, 1), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); !e.Exited || e.Filename != "/b" {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name: "an exec that retires the only child of its exited process recreates it",
			events: []domain.Event{
				forkEv(shKey, initKey), forkEv(kidKey, shKey), exitEv(shKey, 0),
				forkEv(key(10, 50), shKey), exitEv(kidKey, 0),
				execEv(shKey, initKey, "/bin/sh"),
			},
			checks: []func(*testing.T, *Table){size(1, 1), func(t *testing.T, tab *Table) {
				if e := must(t, tab, shKey); e.Exited || e.Origin != OriginExec {
					t.Errorf("entry = %+v", e)
				}
			}},
		},
		{
			name: "exec of an exited process leaves a newer holder of its pid alone",
			events: []domain.Event{
				forkEv(shKey, initKey), forkEv(kidKey, shKey), forkEv(key(10, 500), initKey),
				execEv(shKey, initKey, "/bin/sh"),
			},
			checks: []func(*testing.T, *Table){size(3, 2), stats(Stats{MissedExits: 1})},
		},
		{
			name:   "loss is counted and remembered",
			events: []domain.Event{{Kind: domain.KindLoss, BootNs: 5, Loss: &domain.Loss{}}, {Kind: domain.KindLoss, BootNs: 9, Loss: &domain.Loss{}}},
			checks: []func(*testing.T, *Table){size(0, 0), stats(Stats{Losses: 2, LastLossNs: 9})},
		},
		{
			name: "malformed events are counted",
			events: []domain.Event{
				{}, {Kind: 99}, {Kind: domain.KindExec}, {Kind: domain.KindFork}, {Kind: domain.KindExit},
				{Kind: domain.KindSnapshot}, {Kind: domain.KindCgroup}, {Kind: domain.KindCgroupGone}, {Kind: domain.KindLoss},
				forkEv(domain.ProcKey{}, shKey), execEv(domain.ProcKey{}, shKey, "/a"), exitEv(domain.ProcKey{}, 0),
				snapEv(domain.ProcKey{}, shKey, ""), cgroupEv(0, "/a"), goneEv(0),
				{Kind: domain.KindExit, Fork: &domain.Fork{Process: proc(shKey, initKey)}},
			},
			checks: []func(*testing.T, *Table){size(0, 0), stats(Stats{Malformed: 16})},
		},
		{
			name:   "eviction takes the oldest exit first",
			opts:   Options{MaxEntries: 5},
			events: []domain.Event{forkEv(shKey, initKey), forkEv(kidKey, shKey), forkEv(grdKey, initKey), forkEv(key(13, 130), grdKey), exitEv(grdKey, 0), exitEv(shKey, 0), forkEv(key(14, 140), initKey), forkEv(key(15, 150), initKey)},
			checks: []func(*testing.T, *Table){size(5, 4), gone(grdKey), stats(Stats{Evicted: 1})},
		},
		{
			name:   "eviction takes the least recently touched when nothing has exited",
			opts:   Options{MaxEntries: 2},
			events: []domain.Event{forkEv(shKey, initKey), forkEv(kidKey, initKey), execEv(shKey, initKey, "/a"), forkEv(grdKey, initKey)},
			checks: []func(*testing.T, *Table){size(2, 2), gone(kidKey)},
		},
		{
			name:   "creating a process counts as being touched",
			opts:   Options{MaxEntries: 3},
			events: []domain.Event{forkEv(shKey, initKey), forkEv(kidKey, initKey), forkEv(grdKey, shKey), forkEv(key(13, 130), initKey)},
			checks: []func(*testing.T, *Table){size(3, 3), gone(kidKey)},
		},
		{
			name:   "evicting a child releases its exited creator",
			opts:   Options{MaxEntries: 3},
			events: []domain.Event{forkEv(shKey, initKey), forkEv(kidKey, shKey), forkEv(grdKey, initKey), exitEv(shKey, 0), forkEv(key(13, 130), initKey), forkEv(key(14, 140), initKey)},
			checks: []func(*testing.T, *Table){size(3, 3), gone(shKey)},
		},
		{
			name:   "a table of one",
			opts:   Options{MaxEntries: 1},
			events: []domain.Event{forkEv(shKey, initKey), forkEv(kidKey, shKey)},
			checks: []func(*testing.T, *Table){size(1, 1), gone(shKey)},
		},
		{
			name:   "a process that names itself as creator is not kept by that",
			events: []domain.Event{forkEv(shKey, shKey), exitEv(shKey, 0)},
			checks: []func(*testing.T, *Table){size(0, 0)},
		},
		{
			name:   "a cycle ends the lineage",
			events: []domain.Event{forkEv(shKey, kidKey), forkEv(kidKey, shKey), exitEv(shKey, 0), exitEv(kidKey, 0)},
			checks: []func(*testing.T, *Table){size(2, 0), func(t *testing.T, tab *Table) {
				if got := lineageKeys(tab, shKey); !slices.Equal(got, []domain.ProcKey{shKey, kidKey}) {
					t.Errorf("lineage = %v", got)
				}
			}},
		},
		{
			name: "unknown process has no lineage",
			checks: []func(*testing.T, *Table){func(t *testing.T, tab *Table) {
				if got := tab.Lineage(shKey); got != nil {
					t.Errorf("lineage = %v", got)
				}
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := run(tt.opts, tt.events...)
			for _, check := range tt.checks {
				check(t, tab)
			}
			checkInvariants(t, tab)
		})
	}
}

func TestLineageLimit(t *testing.T) {
	tab := New(Options{})
	for i := uint32(2); i < 200; i++ {
		tab.Apply(forkEv(key(i, uint64(i)), key(i-1, uint64(i-1))))
	}
	got := tab.Lineage(key(199, 199))
	if len(got) != 64 || got[0].Key != key(199, 199) || got[63].Key != key(136, 136) {
		t.Fatalf("lineage has %d entries, first %v", len(got), got[0].Key)
	}
}

func TestLongExitedChain(t *testing.T) {
	const n = 50000
	tab := New(Options{MaxEntries: n})
	for i := uint32(1); i <= n; i++ {
		tab.Apply(forkEv(key(i, uint64(i)), key(i-1, uint64(i-1))))
	}
	for i := uint32(1); i < n; i++ {
		tab.Apply(exitEv(key(i, uint64(i)), 0))
	}
	if tab.Len() != n {
		t.Fatalf("Len = %d", tab.Len())
	}
	tab.Apply(exitEv(key(n, n), 0))
	if tab.Len() != 0 {
		t.Fatalf("Len = %d after the last exit", tab.Len())
	}
}

func TestCopies(t *testing.T) {
	ev := execEv(shKey, initKey, "/bin/sh", "sh", "-i")
	tab := run(Options{}, ev, forkEv(kidKey, shKey))
	ev.Exec.Args[0] = "changed by the caller"
	got := must(t, tab, shKey)
	got.Args[1], got.Comm, got.Parent = "changed", "changed", grdKey
	tab.Lineage(kidKey)[0].Args[0] = "changed"
	for _, k := range []domain.ProcKey{shKey, kidKey} {
		if e := must(t, tab, k); !slices.Equal(e.Args, []string{"sh", "-i"}) || e.Comm != "" {
			t.Errorf("table was changed: %+v", e)
		}
	}
}

func TestCgroups(t *testing.T) {
	id := strings.Repeat("ab", 32)
	docker := "/system.slice/docker-" + id + ".scope"
	expect := func(t *testing.T, tab *Table, k domain.ProcKey, path, container string) {
		t.Helper()
		if e := must(t, tab, k); e.Cgroup != path || e.ContainerID != container {
			t.Errorf("cgroup, container = %q, %q, want %q, %q", e.Cgroup, e.ContainerID, path, container)
		}
	}

	t.Run("order of arrival does not matter", func(t *testing.T) {
		tab := run(Options{}, inGroup(forkEv(shKey, initKey), 7), cgroupEv(7, docker))
		expect(t, tab, shKey, docker, id)
	})
	t.Run("a removed group stays while a process is in it", func(t *testing.T) {
		tab := run(Options{}, cgroupEv(7, docker), inGroup(forkEv(shKey, initKey), 7), goneEv(7), goneEv(7))
		expect(t, tab, shKey, docker, id)
		tab.Apply(exitEv(shKey, 0))
		if len(tab.groups.byID) != 0 {
			t.Errorf("%d groups left", len(tab.groups.byID))
		}
		checkInvariants(t, tab)
	})
	t.Run("a removed empty group is forgotten", func(t *testing.T) {
		tab := run(Options{}, cgroupEv(7, docker), goneEv(7), goneEv(8))
		if len(tab.groups.byID) != 0 {
			t.Errorf("%d groups left", len(tab.groups.byID))
		}
	})
	t.Run("exec moves a process between groups", func(t *testing.T) {
		tab := run(Options{}, cgroupEv(7, "/a"), cgroupEv(8, "/b"), inGroup(forkEv(shKey, initKey), 7),
			goneEv(7), inGroup(execEv(shKey, initKey, "/x"), 8))
		expect(t, tab, shKey, "/b", "")
		if len(tab.groups.byID) != 1 {
			t.Errorf("%d groups left", len(tab.groups.byID))
		}
		checkInvariants(t, tab)
	})
	t.Run("removed then empty then occupied are evicted", func(t *testing.T) {
		tab := run(Options{MaxCgroups: 3},
			cgroupEv(1, "/occupied"), inGroup(forkEv(shKey, initKey), 1),
			cgroupEv(2, "/removed"), inGroup(forkEv(kidKey, initKey), 2), goneEv(2),
			cgroupEv(3, "/idle"), cgroupEv(4, "/new"))
		expect(t, tab, kidKey, "", "")
		expect(t, tab, shKey, "/occupied", "")
		tab.Apply(cgroupEv(5, "/newer"))
		if _, ok := tab.groups.byID[3]; ok {
			t.Error("the oldest empty group was kept")
		}
		expect(t, tab, shKey, "/occupied", "")
		if got := tab.Stats().EvictedCgroups; got != 2 {
			t.Errorf("EvictedCgroups = %d", got)
		}
		checkInvariants(t, tab)
	})
	t.Run("only occupied groups", func(t *testing.T) {
		tab := run(Options{MaxCgroups: 1}, cgroupEv(1, "/a"), inGroup(forkEv(shKey, initKey), 1), cgroupEv(2, "/b"))
		expect(t, tab, shKey, "", "")
		checkInvariants(t, tab)
	})
	t.Run("a cut component is not an id", func(t *testing.T) {
		ev := cgroupEv(7, "/x/"+id)
		ev.Cgroup.PathTruncated = true
		tab := run(Options{}, ev, inGroup(forkEv(shKey, initKey), 7))
		expect(t, tab, shKey, "/x/"+id, "")
		ev = cgroupEv(7, docker+"/ini")
		ev.Cgroup.PathTruncated = true
		tab.Apply(ev)
		expect(t, tab, shKey, docker+"/ini", id)
	})
}

func TestDefaultsAndOrigin(t *testing.T) {
	tab := New(Options{MaxEntries: -1, MaxCgroups: -1})
	if tab.maxEntries != 65536 || tab.groups.limit != 16384 {
		t.Errorf("bounds = %d, %d", tab.maxEntries, tab.groups.limit)
	}
	for o, want := range map[Origin]string{OriginFork: "fork", OriginExec: "exec", OriginSnapshot: "snapshot", 0: "unknown"} {
		if got := o.String(); got != want {
			t.Errorf("String(%d) = %q", o, got)
		}
	}
}

func TestASnapshotKeepsItsArguments(t *testing.T) {
	ev := snapEv(shKey, initKey, "/bin/bash")
	ev.Snapshot.Args = []string{"bash", "-i"}
	table := run(Options{}, ev)
	// The event belongs to the caller, who may reuse its slice.
	ev.Snapshot.Args[1] = "changed"
	if got := must(t, table, shKey).Args; !slices.Equal(got, []string{"bash", "-i"}) {
		t.Errorf("Args = %q, want those of the snapshot", got)
	}
	table.Apply(forkEv(kidKey, shKey))
	if got := must(t, table, kidKey).Args; !slices.Equal(got, []string{"bash", "-i"}) {
		t.Errorf("Args of the child = %q, want those of its creator", got)
	}
}

// namedExec returns an exec that reached a file called image.
func namedExec(k, parent domain.ProcKey, file, image string) domain.Event {
	ev := execEv(k, parent, file)
	ev.Exec.ExeName = image
	return ev
}

func TestTheNameOfTheImageFollowsTheProgramAProcessRuns(t *testing.T) {
	link := namedExec(shKey, initKey, "/tmp/worker", "bash")
	tests := []struct {
		name   string
		events []domain.Event
		of     domain.ProcKey
		want   string
	}{
		{name: "set by the first exec seen", events: []domain.Event{link}, of: shKey, want: "bash"},
		{
			name:   "set by the exec of a process that was forked",
			events: []domain.Event{forkEv(shKey, initKey), link}, of: shKey, want: "bash",
		},
		{
			name:   "replaced by the next exec",
			events: []domain.Event{link, namedExec(shKey, initKey, "/usr/bin/id", "id")}, of: shKey, want: "id",
		},
		{
			name:   "emptied by an exec that does not give it",
			events: []domain.Event{link, execEv(shKey, initKey, "/usr/bin/id")}, of: shKey,
		},
		{name: "inherited by a forked child", events: []domain.Event{link, forkEv(kidKey, shKey)}, of: kidKey, want: "bash"},
		{
			name:   "kept by the child when its creator runs something else",
			events: []domain.Event{link, forkEv(kidKey, shKey), namedExec(shKey, initKey, "/usr/bin/id", "id")},
			of:     kidKey, want: "bash",
		},
		{name: "unknown for a snapshot", events: []domain.Event{snapEv(shKey, initKey, "/bin/bash")}, of: shKey},
		{
			name:   "unknown for the child of a snapshot",
			events: []domain.Event{snapEv(shKey, initKey, "/bin/bash"), forkEv(kidKey, shKey)}, of: kidKey,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := must(t, run(Options{}, tt.events...), tt.of).ExeName; got != tt.want {
				t.Errorf("ExeName = %q, want %q", got, tt.want)
			}
		})
	}
}

// imageExec returns an exec of a file with an identity, an owner and a size,
// at a time of its own.
func imageExec(k, parent domain.ProcKey, file, image string, ino uint64, at uint64) domain.Event {
	ev := namedExec(k, parent, file, image)
	ev.BootNs = at
	ev.Exec.Exe, ev.Exec.ExeLayer = domain.FileID{Dev: 8, Ino: ino}, domain.FileID{Dev: 9, Ino: ino + 1}
	ev.Exec.ExeSize, ev.Exec.ExeOwner, ev.Exec.ExeMode = 100*ino, 1000, 0o100755
	return ev
}

func TestTheImageFromBeforeIsTheProgramThatAskedForTheExecution(t *testing.T) {
	bash := imageExec(shKey, initKey, "/bin/bash", "bash", 5, 100)
	id := imageExec(shKey, initKey, "/usr/bin/id", "id", 7, 200)
	wasBash := Image{
		Exe: domain.FileID{Dev: 8, Ino: 5}, ExeLayer: domain.FileID{Dev: 9, Ino: 6}, ExeSize: 500, ExeOwner: 1000, ExeMode: 0o100755,
		ExeName: "bash", ExePath: "/bin/bash",
	}
	wasID := Image{
		Exe: domain.FileID{Dev: 8, Ino: 7}, ExeLayer: domain.FileID{Dev: 9, Ino: 8}, ExeSize: 700, ExeOwner: 1000, ExeMode: 0o100755,
		ExeName: "id", ExePath: "/usr/bin/id",
	}
	forked := forkEv(kidKey, shKey)
	forked.Fork.Process = bash.Exec.Process
	forked.Fork.Key, forked.Fork.Parent = kidKey, shKey
	kidRuns := imageExec(kidKey, shKey, "/usr/bin/id", "id", 7, 300)
	tests := []struct {
		name   string
		events []domain.Event
		of     domain.ProcKey
		want   Image
	}{
		{name: "nothing for the first exec seen", events: []domain.Event{bash}, of: shKey},
		{name: "the program it ran until then", events: []domain.Event{bash, id}, of: shKey, want: wasBash},
		{
			name:   "the latest one only",
			events: []domain.Event{bash, id, imageExec(shKey, initKey, "/bin/bash", "bash", 5, 400)}, of: shKey, want: wasID,
		},
		{name: "the same event a second time changes nothing", events: []domain.Event{bash, id, id}, of: shKey, want: wasBash},
		{
			name:   "the same program again, at another time",
			events: []domain.Event{bash, imageExec(shKey, initKey, "/bin/bash", "bash", 5, 500)}, of: shKey, want: wasBash,
		},
		{name: "a child has none until it executes", events: []domain.Event{bash, forked}, of: kidKey},
		{name: "a child ran what its creator ran", events: []domain.Event{bash, forked, kidRuns}, of: kidKey, want: wasBash},
		{name: "nothing for a snapshot", events: []domain.Event{snapEv(shKey, initKey, "/bin/bash")}, of: shKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := must(t, run(Options{}, tt.events...), tt.of).Before; got != tt.want {
				t.Errorf("Before = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// credsEv returns a process that was given other user ids.
func credsEv(k domain.ProcKey, uid, euid uint32) domain.Event {
	return domain.Event{Kind: domain.KindCreds, Creds: &domain.Creds{
		Process: domain.Process{Key: k, UID: 1000, EUID: 1000},
		New:     domain.Cred{UID: uid, EUID: euid},
	}}
}

// asUser sets the user ids of the process of an exec event.
func asUser(ev domain.Event, id uint32) domain.Event {
	ev.Exec.UID, ev.Exec.EUID = id, id
	return ev
}

func TestAChangeOfCredentialsChangesWhoAKnownProcessIs(t *testing.T) {
	shell := asUser(execEv(shKey, initKey, "/bin/sh"), 1000)
	table := run(Options{}, shell, credsEv(shKey, 0, 5))
	e := must(t, table, shKey)
	if e.UID != 0 || e.EUID != 5 {
		t.Errorf("UID %d, EUID %d, want 0 and 5", e.UID, e.EUID)
	}
	if e.Parent != initKey || e.Filename != "/bin/sh" || e.Origin != OriginExec {
		t.Errorf("entry = %+v, want the rest as it was", e)
	}
}

func TestAChangeOfCredentialsOfAProcessThatIsNotAliveChangesNothing(t *testing.T) {
	shell := asUser(execEv(shKey, initKey, "/bin/sh"), 1000)

	table := run(Options{}, shell, credsEv(kidKey, 3, 0))
	if _, held := table.Get(kidKey); held || table.Len() != 1 {
		t.Errorf("an unknown process is held, or %d entries", table.Len())
	}

	// The shell is held after its exit because it has a child.
	table = run(Options{}, shell, forkEv(kidKey, shKey), exitEv(shKey, 0), credsEv(shKey, 0, 0))
	if e := must(t, table, shKey); !e.Exited || e.UID != 1000 || e.EUID != 1000 {
		t.Errorf("entry = %+v, want the ids it exited with", e)
	}
}

func TestWhichEventsOfCredentialsAndHoldingsAreMalformed(t *testing.T) {
	tests := []struct {
		name string
		ev   domain.Event
		want uint64
	}{
		{name: "credentials of an unknown process", ev: credsEv(kidKey, 0, 0)},
		{name: "answer about who holds what", ev: domain.Event{Kind: domain.KindHoldings, Holdings: &domain.Holdings{}}},
		{name: "credentials without payload", ev: domain.Event{Kind: domain.KindCreds}, want: 1},
		{name: "credentials with a zero key", ev: credsEv(domain.ProcKey{}, 0, 0), want: 1},
		{name: "answer without payload", ev: domain.Event{Kind: domain.KindHoldings}, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := run(Options{}, tt.ev)
			if got := table.Stats().Malformed; got != tt.want || table.Len() != 0 {
				t.Errorf("Malformed = %d, %d entries, want %d and none", got, table.Len(), tt.want)
			}
		})
	}
}

// codeEv returns a process that is going to run code from a file. It says other
// things about the process than the table holds.
func codeEv(k domain.ProcKey) domain.Event {
	return domain.Event{Kind: domain.KindCode, Code: &domain.Code{
		Process: domain.Process{Key: k, Parent: kidKey, UID: 5, EUID: 5, Comm: "other", CgroupID: 9},
		Path:    "/tmp/evil.so",
	}}
}

func TestACodeEventChangesNothingThatIsKnown(t *testing.T) {
	shell := asUser(execEv(shKey, initKey, "/bin/sh"), 1000)
	before := run(Options{}, shell)

	table := run(Options{}, shell, codeEv(shKey), codeEv(kidKey))
	if got, want := must(t, table, shKey), must(t, before, shKey); !reflect.DeepEqual(got, want) {
		t.Errorf("entry = %+v, want %+v", got, want)
	}
	if table.Len() != 1 || table.Stats() != before.Stats() {
		t.Errorf("%d entries, Stats() = %+v, want 1 and %+v", table.Len(), table.Stats(), before.Stats())
	}
}

// refusedEv returns an execution that a process was not let do.
func refusedEv(k domain.ProcKey) domain.Event {
	return domain.Event{Kind: domain.KindRefused, Refused: &domain.Refused{
		Process:  domain.Process{Key: k, Parent: kidKey, UID: 5, EUID: 5, Comm: "other", CgroupID: 9},
		Filename: "/bin/bash", Name: "bash",
	}}
}

func TestARefusalChangesNothingThatIsKnown(t *testing.T) {
	// The process goes on running what it ran: it was not let run anything else.
	shell := asUser(execEv(shKey, initKey, "/bin/sh"), 33)
	before := run(Options{}, shell)

	table := run(Options{}, shell, refusedEv(shKey), refusedEv(kidKey))
	if got, want := must(t, table, shKey), must(t, before, shKey); !reflect.DeepEqual(got, want) {
		t.Errorf("entry = %+v, want %+v", got, want)
	}
	if table.Len() != 1 || table.Stats() != before.Stats() {
		t.Errorf("%d entries, Stats() = %+v, want 1 and %+v", table.Len(), table.Stats(), before.Stats())
	}
	for name, ev := range map[string]domain.Event{"without payload": {Kind: domain.KindRefused}, "with a zero key": refusedEv(domain.ProcKey{})} {
		if got := run(Options{}, ev).Stats().Malformed; got != 1 {
			t.Errorf("a refusal %s: Malformed = %d, want 1", name, got)
		}
	}
}

func TestWhichEventsOfCodeAreMalformed(t *testing.T) {
	tests := []struct {
		name string
		ev   domain.Event
		want uint64
	}{
		{name: "code of an unknown process", ev: codeEv(kidKey)},
		{name: "code without payload", ev: domain.Event{Kind: domain.KindCode}, want: 1},
		{name: "code with a zero key", ev: codeEv(domain.ProcKey{}), want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := run(Options{}, tt.ev)
			if got := table.Stats().Malformed; got != tt.want || table.Len() != 0 {
				t.Errorf("Malformed = %d, %d entries, want %d and none", got, table.Len(), tt.want)
			}
		})
	}
}

func TestAHelpersEventChangesNothingAndIsMalformedWithoutItsPayload(t *testing.T) {
	shell := execEv(shKey, initKey, "/bin/sh")
	before := run(Options{}, shell)

	table := run(Options{}, shell, domain.Event{Kind: domain.KindHelpers, Helpers: &domain.Helpers{Paths: []string{"/bin/sh"}}})
	if !reflect.DeepEqual(must(t, table, shKey), must(t, before, shKey)) || table.Stats() != before.Stats() || table.Len() != 1 {
		t.Errorf("%d entries, Stats() = %+v, want what was there before", table.Len(), table.Stats())
	}
	if got := run(Options{}, domain.Event{Kind: domain.KindHelpers}).Stats().Malformed; got != 1 {
		t.Errorf("Malformed = %d without payload, want 1", got)
	}
}

func TestWhatDidNotFitFollowsTheProgramAProcessRuns(t *testing.T) {
	cutExec := func(k domain.ProcKey, filename, args bool) domain.Event {
		ev := execEv(k, initKey, "/bin/bash", "bash")
		ev.Exec.FilenameTruncated, ev.Exec.ArgsTruncated = filename, args
		return ev
	}
	cutSnapshot := snapEv(shKey, initKey, "/bin/bash")
	cutSnapshot.Snapshot.ArgsTruncated = true

	tests := []struct {
		name           string
		events         []domain.Event
		of             domain.ProcKey
		filename, args bool
	}{
		{name: "a whole execution", events: []domain.Event{cutExec(shKey, false, false)}, of: shKey},
		{name: "a cut filename", events: []domain.Event{cutExec(shKey, true, false)}, of: shKey, filename: true},
		{name: "cut arguments", events: []domain.Event{cutExec(shKey, false, true)}, of: shKey, args: true},
		{name: "a process seen before", events: []domain.Event{forkEv(shKey, initKey), cutExec(shKey, true, true)},
			of: shKey, filename: true, args: true},
		{name: "a child", events: []domain.Event{cutExec(shKey, true, true), forkEv(kidKey, shKey)},
			of: kidKey, filename: true, args: true},
		{name: "a later execution", events: []domain.Event{cutExec(shKey, true, true), cutExec(shKey, false, false)},
			of: shKey},
		{name: "a process already running", events: []domain.Event{cutSnapshot}, of: shKey, args: true},
		{name: "a child of one", events: []domain.Event{cutSnapshot, forkEv(kidKey, shKey)}, of: kidKey, args: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := must(t, run(Options{}, tt.events...), tt.of)
			if got.FilenameTruncated != tt.filename || got.ArgsTruncated != tt.args {
				t.Errorf("filename cut %t and arguments cut %t, want %t and %t",
					got.FilenameTruncated, got.ArgsTruncated, tt.filename, tt.args)
			}
		})
	}
}
