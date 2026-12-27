/*
 * @file table.go
 * @brief The sensor's view of the machine's processes, built only from the stream of events.
 * @author Santiago Caicedo
 */

// Package proctable keeps the table of processes that the sensor reasons
// about. It is built from the events alone, in stream order, with no I/O, no
// clock and no goroutines, so that a recording replays to exactly the same
// table.
//
// The events cannot be trusted: their strings are chosen by the processes
// being watched, a recording can be forged, and records are lost when the
// kernel ring fills up. The table therefore accepts any sequence of events,
// holds a bounded number of processes and control groups, and never follows
// parent links without a limit. The size of each string it holds is that of
// the event that brought it, which is for the source of the events to bound.
package proctable

import (
	"path"
	"slices"

	"github.com/santyxswc/shellwatch/internal/domain"
)

const (
	defaultMaxEntries = 65536
	defaultMaxCgroups = 16384

	// maxLineage bounds how far back a lineage goes. Real chains are far
	// shorter; a forged one must not make a reader do unbounded work.
	maxLineage = 64
)

// Options sets the bounds of a Table. They exist because the number of
// processes and groups on a machine is up to whoever runs on it.
type Options struct {
	// MaxEntries is the number of processes held, alive or remembered; 65536
	// when zero or less.
	MaxEntries int
	// MaxCgroups is the number of control groups held; 16384 when zero or
	// less.
	MaxCgroups int
}

// Origin is how the table first learned of a process. It says how much to
// expect of an entry. One whose creation was seen names its creator. One that
// comes from an exec had its fork lost, and one from a snapshot was created
// before the sensor started: the parent of both is whoever the kernel
// considered the parent at that moment, which may be the process that adopted
// it rather than the one that created it.
type Origin uint8

// Origins of an entry.
const (
	// OriginFork is a process whose creation was seen.
	OriginFork Origin = iota + 1
	// OriginExec is a process first seen replacing its image.
	OriginExec
	// OriginSnapshot is a process that was running when the sensor started.
	OriginSnapshot
)

// String returns the name of the origin, for logs.
func (o Origin) String() string {
	switch o {
	case OriginFork:
		return "fork"
	case OriginExec:
		return "exec"
	case OriginSnapshot:
		return "snapshot"
	default:
		return "unknown"
	}
}

// Entry is what the table knows about one process. It is a copy: changing it
// changes nothing in the table.
type Entry struct {
	// Process holds the latest facts reported, except Parent, which is the one
	// reported when the entry was created and never changes. The kernel hands
	// orphans to another process, but it is the creator that explains where a
	// process came from.
	domain.Process

	// Origin is how the table first learned of the process.
	Origin Origin
	// Filename and Args are those of the latest exec seen. A forked child has
	// its creator's until it execs, because it is a copy of it. They are
	// chosen by the watched process and must be escaped before being shown.
	Filename string
	Args     []string
	// FilenameTruncated and ArgsTruncated say that those did not fit in the
	// record they came in.
	FilenameTruncated bool
	ArgsTruncated     bool
	// ExeName is the name of the file of the image in its directory, as the
	// latest exec seen gave it. Unlike Filename it is not what the caller
	// wrote: a link of another name does not change it.
	ExeName string
	// ExePath is an absolute path of the running file, for display only. It is
	// empty when none is known, which includes an exec given a relative or a
	// truncated path.
	ExePath string
	// Cgroup is the path of the group in CgroupID, when known, and ContainerID
	// the container it belongs to, when it is one.
	Cgroup      string
	ContainerID string
	// Pod is the pod of Kubernetes that the group belongs to, when it is one.
	Pod Pod
	// Before is the image that the process ran until its latest exec: the
	// program that asked for the one it runs now. It is zero when the process
	// was not seen to run anything before.
	Before Image
	// Exited is set once the process is known to be over. Such an entry is
	// kept only while a held process was created by it.
	Exited bool
	// ExitCode is the wait status of an exited process. It is zero when the
	// exit was never seen and was inferred from the reuse of the pid.
	ExitCode uint32
}

// Image is a file that a process ran: its identity, who controls it, and what
// it is called. The names are chosen by the watched system and are for display
// only.
type Image struct {
	Exe      domain.FileID
	ExeLayer domain.FileID
	ExeSize  uint64
	ExeOwner uint32
	ExeMode  uint32
	ExeName  string
	ExePath  string
}

// Stats counts what happened to the table that its entries do not show, so
// that the holes and the pressure it has been under can be reported.
type Stats struct {
	// Evicted and EvictedCgroups count what was given up to stay within the
	// bounds.
	Evicted        uint64
	EvictedCgroups uint64
	// MissedExits counts the times the reuse of a pid showed that the exit of
	// a process had not been seen.
	MissedExits uint64
	// UnknownExits counts exits of processes that were not held.
	UnknownExits uint64
	// Malformed counts events that were ignored: unknown kind, missing
	// payload, zero process key, zero control group id, or the names of a pod
	// for a group that is not known or is not of that pod.
	Malformed uint64
	// Losses counts Loss events and LastLossNs is the BootNs of the latest.
	Losses     uint64
	LastLossNs uint64
}

// node is a held process.
type node struct {
	proc     domain.Process
	origin   Origin
	filename string
	args     []string
	exeName  string
	exePath  string
	// before is the image that the process ran until its latest exec.
	// execSeen says that one was seen, and execAt when it was.
	before   Image
	execSeen bool
	execAt   uint64
	// filenameCut and argsCut are set when those did not fit in the record.
	filenameCut bool
	argsCut     bool
	exited      bool
	// inferred is set when the exit was deduced rather than seen, so that the
	// exit code is still to be learned.
	inferred bool
	exitCode uint32
	// queued places the node in Table.alive or Table.dead.
	queued item[*node]
}

// Table is the process table. It is not safe for concurrent use: a single
// goroutine, the one that consumes the event stream, applies events to it and
// reads it.
type Table struct {
	maxEntries int
	nodes      map[domain.ProcKey]*node
	// live holds the one entry per pid that is not known to have exited.
	live map[uint32]*node
	// children counts the held entries created by each key. The creator itself
	// need not be held: in a snapshot a child can come before its parent.
	children map[domain.ProcKey]int
	// alive is ordered from the least to the most recently touched, and dead
	// from the oldest exit to the newest.
	alive, dead queue[*node]
	groups      groups
	stats       Stats
}

// New returns an empty table.
func New(opts Options) *Table {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = defaultMaxEntries
	}
	if opts.MaxCgroups <= 0 {
		opts.MaxCgroups = defaultMaxCgroups
	}
	return &Table{
		maxEntries: opts.MaxEntries,
		nodes:      make(map[domain.ProcKey]*node),
		live:       make(map[uint32]*node),
		children:   make(map[domain.ProcKey]int),
		groups: groups{
			limit:   opts.MaxCgroups,
			byID:    make(map[uint64]*group),
			members: make(map[uint64]int),
		},
	}
}

// Apply updates the table with one event. Events must be given in stream
// order, since that is the only thing that relates them. A malformed event is
// counted and otherwise ignored.
//
// At most one entry per pid is alive: when a process is created or execs and
// an alive entry has its pid with another start time, the one that started
// first is over and its exit was missed. When the newcomer is the older one it
// is recorded as already exited, and therefore held only if some held entry
// was created by it.
//
// The table does not remember what it has dropped, so an exec of a process
// that has already exited and was let go brings it back as alive. An exec of
// an exited process that is still held updates it but does not revive it.
func (t *Table) Apply(ev domain.Event) {
	switch {
	case ev.Kind == domain.KindFork && ev.Fork != nil && !ev.Fork.Key.IsZero():
		t.fork(ev.Fork)
	case ev.Kind == domain.KindExec && ev.Exec != nil && !ev.Exec.Key.IsZero():
		t.exec(ev.Exec, ev.BootNs)
	case ev.Kind == domain.KindExit && ev.Exit != nil && !ev.Exit.Proc.IsZero():
		t.exit(ev.Exit)
	case ev.Kind == domain.KindSnapshot && ev.Snapshot != nil && !ev.Snapshot.Key.IsZero():
		t.snapshot(ev.Snapshot)
	case ev.Kind == domain.KindCgroup && ev.Cgroup != nil && ev.Cgroup.ID != 0:
		t.groups.add(ev.Cgroup)
	case ev.Kind == domain.KindCgroupGone && ev.CgroupGone != nil && ev.CgroupGone.ID != 0:
		t.groups.remove(ev.CgroupGone.ID)
	case ev.Kind == domain.KindLoss && ev.Loss != nil:
		t.stats.Losses++
		t.stats.LastLossNs = ev.BootNs
	case ev.Kind == domain.KindCreds && ev.Creds != nil && !ev.Creds.Key.IsZero():
		t.creds(ev.Creds)
	case ev.Kind == domain.KindHoldings && ev.Holdings != nil:
		// An answer about who holds what says nothing about who exists.
	case ev.Kind == domain.KindCode && ev.Code != nil && !ev.Code.Key.IsZero():
		// Nor does the code that a process runs change what is known about it.
	case ev.Kind == domain.KindHelpers && ev.Helpers != nil:
		// Nor what the kernel would start.
	case ev.Kind == domain.KindRefused && ev.Refused != nil && !ev.Refused.Key.IsZero():
		// Nor an execution that did not happen: the process runs what it ran.
	case ev.Kind == domain.KindModule && ev.Module != nil && !ev.Module.Key.IsZero():
		// Nor what a process puts into the kernel.
	case ev.Kind == domain.KindBPF && ev.BPF != nil && !ev.BPF.Key.IsZero():
	case ev.Kind == domain.KindAccount && ev.Account != nil && !ev.Account.Key.IsZero():
		// Nor a file that a process changes.
	case ev.Kind == domain.KindPod && ev.Pod != nil && ev.Pod.CgroupID != 0 && t.groups.name(ev.Pod):
	default:
		t.stats.Malformed++
	}
}

// Get returns the entry of a process, if it is held.
func (t *Table) Get(key domain.ProcKey) (Entry, bool) {
	n := t.nodes[key]
	if n == nil {
		return Entry{}, false
	}
	return t.entry(n), true
}

// Place returns the control group of a process, the uid of its pod and the id
// of its container, as the path of the group names them. The uid is empty
// when the process is not held, when its group is not known and when the group
// is not of a pod. It copies nothing, so it can be asked on every event.
func (t *Table) Place(key domain.ProcKey) (cgroup uint64, podUID, containerID string) {
	n := t.nodes[key]
	if n == nil {
		return 0, "", ""
	}
	gr := t.groups.byID[n.proc.CgroupID]
	if gr == nil {
		return 0, "", ""
	}
	return gr.id, gr.pod, gr.container
}

// Lineage returns the process, then the process that created it, and so on:
// the answer to where a process came from. It stops at a creator that is not
// held, at a key already listed, since a forged stream can describe a cycle,
// and after 64 entries. It is nil when the process is not held.
func (t *Table) Lineage(key domain.ProcKey) []Entry {
	var line []Entry
	for n := t.nodes[key]; n != nil && len(line) < maxLineage; n = t.nodes[n.proc.Parent] {
		if slices.ContainsFunc(line, func(e Entry) bool { return e.Key == n.proc.Key }) {
			break
		}
		line = append(line, t.entry(n))
	}
	return line
}

// Len returns the number of entries held.
func (t *Table) Len() int {
	return len(t.nodes)
}

// Alive returns the number of entries not known to have exited.
func (t *Table) Alive() int {
	return len(t.live)
}

// Stats returns the counters accumulated since the table was made.
func (t *Table) Stats() Stats {
	s := t.stats
	s.EvictedCgroups = t.groups.evicted
	return s
}

func (t *Table) entry(n *node) Entry {
	cgroup, container, pod := t.groups.resolve(n.proc.CgroupID)
	return Entry{
		Process:  n.proc,
		Origin:   n.origin,
		Filename: n.filename,
		Args:     slices.Clone(n.args),

		FilenameTruncated: n.filenameCut,
		ArgsTruncated:     n.argsCut,

		ExeName:     n.exeName,
		ExePath:     n.exePath,
		Before:      n.before,
		Cgroup:      cgroup,
		ContainerID: container,
		Pod:         pod,
		Exited:      n.exited,
		ExitCode:    n.exitCode,
	}
}

func (t *Table) fork(f *domain.Fork) {
	if t.nodes[f.Key] != nil {
		return
	}
	n := &node{proc: f.Process, origin: OriginFork}
	if creator := t.nodes[f.Parent]; creator != nil {
		// Sharing the slice is safe: no node ever writes into one.
		n.filename, n.args, n.exeName, n.exePath = creator.filename, creator.args, creator.exeName, creator.exePath
		n.filenameCut, n.argsCut = creator.filenameCut, creator.argsCut
	}
	t.insert(n)
}

// creds notes who a process became. The event is taken before the change,
// which cannot fail from there on, so the new ids are those of the process
// from now on.
func (t *Table) creds(c *domain.Creds) {
	if n := t.nodes[c.Key]; n != nil && !n.exited {
		n.proc.UID, n.proc.EUID = c.New.UID, c.New.EUID
	}
}

func (t *Table) snapshot(s *domain.Snapshot) {
	if t.nodes[s.Key] != nil {
		return
	}
	// The event belongs to the caller, who may reuse its slice.
	t.insert(&node{proc: s.Process, origin: OriginSnapshot, exePath: s.ExePath, args: slices.Clone(s.Args), argsCut: s.ArgsTruncated})
}

// exec notes the program that a process runs from now on. at is when the
// kernel said so. An event that is applied a second time changes nothing, and
// the time is how the second one is told: the image that the process ran before
// must stay the one from before the first.
func (t *Table) exec(e *domain.Exec, at uint64) {
	n := t.nodes[e.Key]
	if n != nil {
		if other := t.live[e.Key.PID]; other != nil && other.proc.Key.StartNs < e.Key.StartNs {
			t.stats.MissedExits++
			t.retire(other)
			// A forged stream can make the retired process the only child of
			// this exited one, which then went with it.
			n = t.nodes[e.Key]
		}
	}

	exePath := ""
	if path.IsAbs(e.Filename) && !e.FilenameTruncated {
		exePath = e.Filename
	}
	// The event belongs to the caller, who may reuse its slice.
	args := slices.Clone(e.Args)

	if n == nil {
		t.insert(&node{
			proc: e.Process, origin: OriginExec, filename: e.Filename, args: args, exeName: e.ExeName, exePath: exePath,
			filenameCut: e.FilenameTruncated, argsCut: e.ArgsTruncated, execSeen: true, execAt: at,
		})
		return
	}
	if old := n.proc.CgroupID; old != e.CgroupID {
		t.groups.leave(old)
		t.groups.join(e.CgroupID)
	}
	creator := n.proc.Parent
	if !n.execSeen || n.execAt != at {
		n.before = Image{
			Exe: n.proc.Exe, ExeLayer: n.proc.ExeLayer, ExeSize: n.proc.ExeSize, ExeOwner: n.proc.ExeOwner, ExeMode: n.proc.ExeMode,
			ExeName: n.exeName, ExePath: n.exePath,
		}
		n.execSeen, n.execAt = true, at
	}
	n.proc = e.Process
	n.proc.Parent = creator
	n.filename, n.args, n.exeName, n.exePath = e.Filename, args, e.ExeName, exePath
	n.filenameCut, n.argsCut = e.FilenameTruncated, e.ArgsTruncated
	if !n.exited {
		t.alive.push(&n.queued)
	}
}

func (t *Table) exit(e *domain.Exit) {
	n := t.nodes[e.Proc]
	switch {
	case n == nil:
		t.stats.UnknownExits++
	case !n.exited:
		n.exitCode = e.Code
		t.markExited(n)
	case n.inferred:
		n.exitCode, n.inferred = e.Code, false
	}
}

// insert adds a process that is not held, settling who owns its pid and making
// room for it.
func (t *Table) insert(n *node) {
	key := n.proc.Key
	other := t.live[key.PID]
	if other != nil {
		t.stats.MissedExits++
	}
	stale := other != nil && other.proc.Key.StartNs > key.StartNs
	if stale && t.children[key] == 0 {
		return
	}

	n.queued.owner = n
	t.nodes[key] = n
	if creator := n.proc.Parent; countsAsChild(&n.proc) {
		t.children[creator]++
		// A process that creates others is in use: without this a long-lived
		// server that never execs again would be the first to be evicted.
		if c := t.nodes[creator]; c != nil && !c.exited {
			t.alive.push(&c.queued)
		}
	}
	t.groups.join(n.proc.CgroupID)

	if stale {
		n.exited, n.inferred = true, true
		t.dead.push(&n.queued)
	} else {
		// Only now that n is counted, so that a creator it shares with the
		// retired process is not dropped from under it.
		if other != nil {
			t.retire(other)
		}
		t.live[key.PID] = n
		t.alive.push(&n.queued)
	}

	for len(t.nodes) > t.maxEntries {
		victim := t.dead.front
		if victim == nil {
			victim = t.alive.front
		}
		t.stats.Evicted++
		t.remove(victim.owner)
	}
}

// retire marks as over a process whose exit was missed.
func (t *Table) retire(n *node) {
	n.inferred = true
	t.markExited(n)
}

func (t *Table) markExited(n *node) {
	if t.live[n.proc.Key.PID] == n {
		delete(t.live, n.proc.Key.PID)
	}
	n.exited = true
	t.dead.push(&n.queued)
	if t.children[n.proc.Key] == 0 {
		t.remove(n)
	}
}

// remove drops an entry, and then every exited ancestor that was held only to
// explain it. It is a loop rather than a recursion because a chain of exited
// processes can be as long as the table.
func (t *Table) remove(n *node) {
	for n != nil {
		key := n.proc.Key
		n.queued.unlink()
		delete(t.nodes, key)
		if t.live[key.PID] == n {
			delete(t.live, key.PID)
		}
		t.groups.leave(n.proc.CgroupID)

		if !countsAsChild(&n.proc) {
			return
		}
		creator := n.proc.Parent
		t.children[creator]--
		if t.children[creator] > 0 {
			return
		}
		delete(t.children, creator)
		n = t.nodes[creator]
		if n != nil && !n.exited {
			return
		}
	}
}

// countsAsChild reports whether a process keeps its creator's entry needed. A
// forged process that names itself as its creator does not: it would keep
// itself for ever.
func countsAsChild(p *domain.Process) bool {
	return !p.Parent.IsZero() && p.Parent != p.Key
}
