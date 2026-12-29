/*
 * @file engine_test.go
 * @brief Tests of the engine over a real process table: what raises an alert, how incidents grow, escalate,
 *        close and are given up.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// key returns the identity of a process.
func key(pid uint32, start uint64) domain.ProcKey { return domain.ProcKey{PID: pid, StartNs: start} }

var (
	initKey  = key(1, 1)
	shKey    = key(10, 100)
	kidKey   = key(11, 110)
	grdKey   = key(12, 120)
	otherKey = key(20, 200)
)

// quiet is the descriptors of an ordinary process, netFD those of a remote
// shell, netIn and netOut those of one that only reads or only writes.
var (
	quiet  = [3]domain.Descriptor{ttyFD(), ttyFD(), ttyFD()}
	netAll = [3]domain.Descriptor{tcpFD(), tcpFD(), tcpFD()}
	netIn  = [3]domain.Descriptor{tcpFD(), ttyFD(), ttyFD()}
	netOut = [3]domain.Descriptor{ttyFD(), tcpFD(), ttyFD()}
)

// proc returns the facts about a process.
func proc(k, parent domain.ProcKey, comm string, stdio [3]domain.Descriptor) domain.Process {
	return domain.Process{Key: k, Parent: parent, Comm: comm, Stdio: stdio}
}

// forkEv returns the creation of a process.
func forkEv(k, parent domain.ProcKey, stdio [3]domain.Descriptor) domain.Event {
	return domain.Event{Kind: domain.KindFork, Fork: &domain.Fork{Process: proc(k, parent, "forked", stdio)}}
}

// execEv returns an execution of file, which gives the process its name too.
func execEv(k, parent domain.ProcKey, file string, stdio [3]domain.Descriptor) domain.Event {
	name := file[strings.LastIndexByte(file, '/')+1:]
	return domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{
		Process: proc(k, parent, name, stdio), Filename: file, Args: []string{name, "-i"},
	}}
}

// snapEv returns a process that was already running.
func snapEv(k, parent domain.ProcKey, exe string, stdio [3]domain.Descriptor) domain.Event {
	name := exe[strings.LastIndexByte(exe, '/')+1:]
	return domain.Event{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{
		Process: proc(k, parent, name, stdio), ExePath: exe,
	}}
}

// exitEv returns the end of a process.
func exitEv(k domain.ProcKey) domain.Event {
	return domain.Event{Kind: domain.KindExit, Exit: &domain.Exit{Proc: k}}
}

// sensor is a table and an engine fed as the tracker and the detector do.
type sensor struct {
	table  *proctable.Table
	engine *Engine
}

// newSensor returns a sensor with an empty table and the given bounds.
func newSensor(opts Options) sensor {
	table := proctable.New(proctable.Options{})
	return sensor{table: table, engine: New(table, opts)}
}

// apply gives one event to the table and then to the engine.
func (s sensor) apply(ev domain.Event) []Alert {
	s.table.Apply(ev)
	return s.engine.Apply(ev)
}

// none applies events that must raise no alert.
func (s sensor) none(t *testing.T, evs ...domain.Event) {
	t.Helper()
	for i, ev := range evs {
		if got := s.apply(ev); len(got) != 0 {
			t.Fatalf("event %d (%s): alerts = %+v, want none", i, ev.Kind, got)
		}
	}
}

// one applies an event that must raise exactly one alert.
func (s sensor) one(t *testing.T, ev domain.Event) Alert {
	t.Helper()
	got := s.apply(ev)
	if len(got) != 1 {
		t.Fatalf("%s: %d alerts, want one (%+v)", ev.Kind, len(got), got)
	}
	return got[0]
}

// check compares the counters and the number of open incidents.
func (s sensor) check(t *testing.T, want Stats, open int) {
	t.Helper()
	if got := s.engine.Stats(); got != want {
		t.Errorf("Stats() = %+v, want %+v", got, want)
	}
	if got := s.engine.Open(); got != open {
		t.Errorf("Open() = %d, want %d", got, open)
	}
}

// containerID is the id of the container in the scenario of the whole alert.
var containerID = strings.Repeat("3f2a9c1d", 8)

// groupPath is the control group of that container.
var groupPath = "/system.slice/docker-" + containerID + ".scope"

// prelude returns the events that set up a shell, inside a container, that
// descends from the first process.
func prelude() []domain.Event {
	sh := snapEv(shKey, initKey, "/bin/bash", quiet)
	sh.Snapshot.CgroupID = 7
	return []domain.Event{
		{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: groupPath, Existing: true}},
		snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet),
		sh,
	}
}

// lineageBelowShell is the lineage of a child of the shell of the prelude.
func lineageBelowShell(child Ancestor) []Ancestor {
	return []Ancestor{
		child,
		{Key: shKey, Comm: "bash", ExePath: "/bin/bash"},
		{Key: initKey, Comm: "init", ExePath: "/sbin/init"},
	}
}

var at = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

// stamped sets the two clocks of an event.
func stamped(ev domain.Event) domain.Event {
	ev.BootNs, ev.Time = 5000, at
	return ev
}

// wantAlert returns the alert that opens the first incident on the child of the
// shell of the prelude, with the fields all triggers share.
func wantAlert(trigger domain.Kind, p domain.Process) Alert {
	return Alert{
		BootNs: 5000, Time: at, Incident: 1, Change: Opened,
		Severity: SeverityCritical, Rules: []Rule{DirectShell}, Rule: DirectShell,
		Reasons: []string{
			"standard input and output are a TCP socket connected to 10.0.0.9 port 4444",
			"the program is named like a shell or a script interpreter: bash",
		},
		Peer: remoteEnd, Trigger: trigger, Process: p,
		Complete: true, Cgroup: groupPath, Container: containerID,
		Root: p.Key, Signals: 1,
	}
}

func TestAlertOnExecCarriesEverythingKnown(t *testing.T) {
	s := newSensor(Options{})
	fork := forkEv(kidKey, shKey, quiet)
	fork.Fork.CgroupID = 7
	s.none(t, append(prelude(), fork)...)

	ev := stamped(execEv(kidKey, shKey, "/usr/bin/bash", netAll))
	ev.Exec.CgroupID = 7
	got := s.one(t, ev)

	want := wantAlert(domain.KindExec, ev.Exec.Process)
	want.Filename, want.Args, want.ExePath = "/usr/bin/bash", []string{"bash", "-i"}, "/usr/bin/bash"
	want.Lineage = lineageBelowShell(Ancestor{Key: kidKey, Comm: "bash", ExePath: "/usr/bin/bash"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("alert = %+v\nwant    %+v", got, want)
	}
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 1}, 1)
}

func TestAlertOnForkTakesTheProgramFromTheTable(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)

	ev := stamped(forkEv(kidKey, shKey, netAll))
	ev.Fork.CgroupID = 7
	got := s.one(t, ev)

	// The child is a copy of its creator: it runs what the shell runs. The
	// shell came from a snapshot, so it has no file name and no arguments.
	want := wantAlert(domain.KindFork, ev.Fork.Process)
	want.ExePath = "/bin/bash"
	want.Lineage = lineageBelowShell(Ancestor{Key: kidKey, Comm: "forked", ExePath: "/bin/bash"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("alert = %+v\nwant    %+v", got, want)
	}
}

func TestAlertOnForkCarriesTheFileAndArgumentsOfTheCreator(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, execEv(shKey, initKey, "/bin/bash", quiet))

	got := s.one(t, forkEv(kidKey, shKey, netAll))
	if got.Filename != "/bin/bash" || !slices.Equal(got.Args, []string{"bash", "-i"}) || got.Trigger != domain.KindFork {
		t.Errorf("alert = %+v, want the file and arguments of the creator", got)
	}
	if got.Complete {
		t.Error("a lineage whose first process was never seen is said to be complete")
	}
}

func TestAlertOnSnapshot(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)

	ev := stamped(snapEv(kidKey, shKey, "/usr/bin/bash", netAll))
	ev.Snapshot.CgroupID = 7
	got := s.one(t, ev)

	want := wantAlert(domain.KindSnapshot, ev.Snapshot.Process)
	want.ExePath = "/usr/bin/bash"
	want.Lineage = lineageBelowShell(Ancestor{Key: kidKey, Comm: "bash", ExePath: "/usr/bin/bash"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("alert = %+v\nwant    %+v", got, want)
	}
}

func TestTheNameOfTheProgramIsAskedForInOrder(t *testing.T) {
	// comm is all there is for a fork whose creator was never seen.
	s := newSensor(Options{})
	ev := forkEv(kidKey, shKey, netAll)
	ev.Fork.Comm = "python3"
	if got := s.one(t, ev); got.Severity != SeverityCritical {
		t.Errorf("severity = %s, want critical from the command name", got.Severity)
	}
}

func TestOrdinaryDescriptorsRaiseNothing(t *testing.T) {
	s := newSensor(Options{})
	services := [3]domain.Descriptor{listenFD(), unixFD(), pipeFD()}
	s.none(t, append(prelude(),
		forkEv(kidKey, shKey, quiet),
		execEv(kidKey, shKey, "/bin/sh", services),
		snapEv(otherKey, initKey, "/bin/sh", [3]domain.Descriptor{}),
		exitEv(kidKey),
	)...)
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Asked: 1}, 0)
}

func TestLaterSignalsOfTheSameIncidentRaiseNothing(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(shKey, initKey, "/bin/bash", netAll))
	s.none(t,
		forkEv(kidKey, shKey, netAll),
		execEv(kidKey, shKey, "/usr/bin/id", netAll),
		execEv(shKey, initKey, "/bin/bash", netAll),
	)
	s.check(t, Stats{Signals: 4, Alerts: 1, Opened: 1}, 1)
}

func TestAHigherSeverityEscalatesAndALowerOneDoesNotLowerIt(t *testing.T) {
	s := newSensor(Options{})
	first := s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netOut))
	if first.Severity != SeverityLow || first.Change != Opened {
		t.Fatalf("first alert = %+v", first)
	}

	second := s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netAll))
	if second.Change != Escalated || second.Severity != SeverityHigh || second.Incident != 1 || second.Signals != 2 {
		t.Errorf("second alert = %+v, want incident 1 escalated to high", second)
	}

	third := s.one(t, execEv(shKey, initKey, "/bin/sh", netAll))
	if third.Change != Escalated || third.Severity != SeverityCritical || third.Signals != 3 {
		t.Errorf("third alert = %+v, want critical", third)
	}

	s.none(t,
		execEv(shKey, initKey, "/usr/bin/nc", netOut),
		execEv(shKey, initKey, "/bin/sh", netAll),
	)
	s.check(t, Stats{Signals: 5, Alerts: 3, Opened: 1}, 1)
}

func TestAnAlertKeepsItsRulesAfterTheIncidentGoesOn(t *testing.T) {
	s := newSensor(Options{})
	first := s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netOut))
	second := s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netIn))
	first.Rules[0] = "changed"
	if second.Rules[0] != DirectShell {
		t.Error("two alerts share their list of rules")
	}
}

func TestWhatAMemberStartsBelongsToItsIncident(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netIn))
	// The child and grandchild have ordinary descriptors until the last one.
	s.none(t,
		forkEv(kidKey, shKey, quiet),
		forkEv(grdKey, kidKey, quiet),
	)
	got := s.one(t, execEv(grdKey, kidKey, "/bin/sh", netAll))
	if got.Incident != 1 || got.Change != Escalated || got.Root != shKey || got.Signals != 2 {
		t.Errorf("alert = %+v, want incident 1 rooted at the first process", got)
	}

	s.none(t, exitEv(shKey), exitEv(grdKey))
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1}, 1)
	s.none(t, exitEv(kidKey))
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1, Closed: 1}, 0)
}

func TestAProcessWhoseForkWasLostJoinsThroughItsLineage(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(shKey, initKey, "/bin/sh", netAll))
	s.none(t, execEv(kidKey, shKey, "/usr/bin/id", netAll))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1}, 1)

	// It is a member now: it keeps the incident open alone.
	s.none(t, exitEv(shKey))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1}, 1)
	s.none(t, exitEv(kidKey))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1, Closed: 1}, 0)
}

func TestASignalAfterTheIncidentClosedOpensTheNextOne(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(shKey, initKey, "/bin/sh", netAll))
	s.none(t, exitEv(shKey), exitEv(shKey), exitEv(otherKey))
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Closed: 1}, 0)

	got := s.one(t, execEv(otherKey, initKey, "/bin/sh", netAll))
	if got.Incident != 2 || got.Change != Opened || got.Root != otherKey || got.Signals != 1 {
		t.Errorf("alert = %+v, want a new incident 2", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 2, Closed: 1}, 1)
}

func TestAPidThatComesBackWithAnotherStartTimeDropsTheOldMember(t *testing.T) {
	again := key(shKey.PID, shKey.StartNs+1000)
	tests := []struct {
		name string
		ev   domain.Event
		news bool
	}{
		{name: "fork", ev: forkEv(again, initKey, quiet)},
		{name: "exec", ev: execEv(again, initKey, "/bin/ls", quiet)},
		{name: "snapshot", ev: snapEv(again, initKey, "/bin/ls", quiet)},
		{name: "exec that signals", ev: execEv(again, initKey, "/bin/sh", netAll), news: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.one(t, execEv(shKey, initKey, "/bin/sh", netAll))
			got := s.apply(tt.ev)
			if !tt.news {
				if len(got) != 0 {
					t.Fatalf("alerts = %+v", got)
				}
				s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Closed: 1}, 0)
				return
			}
			if len(got) != 1 || got[0].Incident != 2 || got[0].Change != Opened {
				t.Fatalf("alerts = %+v, want a new incident", got)
			}
			s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 2, Closed: 1}, 1)
		})
	}
}

// root returns the i-th of a set of unrelated processes.
func root(i int) domain.ProcKey { return key(uint32(100+i), 1000) } //nolint:gosec // small test numbers

// shellAt returns the execution that opens an incident on root i.
func shellAt(i int) domain.Event { return execEv(root(i), initKey, "/bin/sh", netAll) }

// again returns a further signal of the process of root i.
func again(i int) domain.Event { return execEv(root(i), initKey, "/usr/bin/nc", netOut) }

func TestTheQuietestIncidentIsGivenUpFirst(t *testing.T) {
	s := newSensor(Options{MaxIncidents: 3})
	s.one(t, shellAt(1))
	s.one(t, shellAt(2))
	s.one(t, shellAt(3))
	// Activity of the oldest makes the second one the quietest.
	s.none(t, again(1))

	s.one(t, shellAt(4)) // gives up 2
	s.check(t, Stats{Signals: 5, Alerts: 4, Opened: 4, Evicted: 1}, 3)
	s.none(t, again(1), again(3), again(4))

	// The process of the incident that was given up opens a new one, which
	// takes the place of the quietest, 1.
	if got := s.one(t, again(2)); got.Incident != 5 || got.Change != Opened {
		t.Errorf("alert = %+v, want a new incident 5", got)
	}
	s.none(t, again(3), again(4))
	if got := s.one(t, again(1)); got.Incident != 6 {
		t.Errorf("alert = %+v, want a new incident 6", got)
	}
	if got := s.engine.Stats().Evicted; got != 3 {
		t.Errorf("Evicted = %d, want 3", got)
	}
}

func TestOnlyASignalMakesRoomWhenTheEngineIsFull(t *testing.T) {
	s := newSensor(Options{MaxMembers: 3})
	s.one(t, shellAt(1))
	s.one(t, shellAt(2))
	s.one(t, shellAt(3))
	s.none(t, again(1))

	// A child that only inherits is not remembered when there is no room, and
	// nothing is given up for it: a suspect that creates processes without end
	// cannot push the other incidents out.
	s.none(t, forkEv(kidKey, root(3), quiet), forkEv(grdKey, root(3), quiet))
	s.check(t, Stats{Signals: 4, Alerts: 3, Opened: 3}, 3)
	if _, held := s.engine.members[kidKey]; held || len(s.engine.members) != 3 {
		t.Errorf("members = %v, want the three roots only", s.engine.members)
	}

	// A process a rule fires on does make room, and 2 is the quietest of the
	// others.
	if got := s.one(t, shellAt(4)); got.Incident != 4 || got.Change != Opened {
		t.Errorf("alert = %+v, want a new incident 4", got)
	}
	s.check(t, Stats{Signals: 5, Alerts: 4, Opened: 4, Evicted: 1}, 3)
	if _, held := s.engine.members[root(2)]; held || len(s.engine.members) != 3 {
		t.Errorf("members = %v, want 2 given up and three held", s.engine.members)
	}
	s.none(t, again(1), again(3), again(4))
}

func TestAnIncidentThatAloneFillsTheEngineStopsRememberingButKeepsCounting(t *testing.T) {
	s := newSensor(Options{MaxMembers: 2})
	s.one(t, execEv(shKey, initKey, "/usr/bin/nc", netIn))
	s.none(t, forkEv(kidKey, shKey, quiet), forkEv(grdKey, shKey, quiet), forkEv(otherKey, shKey, quiet))
	if got := len(s.engine.members); got != 2 {
		t.Fatalf("%d members, want the bound of 2", got)
	}

	// A process that is not remembered still reaches the incident through the
	// processes it descends from.
	got := s.one(t, execEv(grdKey, shKey, "/bin/sh", netAll))
	if got.Incident != 1 || got.Change != Escalated || got.Signals != 2 {
		t.Errorf("alert = %+v, want incident 1 escalated", got)
	}
	if got := len(s.engine.members); got != 2 {
		t.Errorf("%d members after a signal, want 2", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1}, 1)

	s.none(t, exitEv(grdKey), exitEv(shKey), exitEv(kidKey))
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1, Closed: 1}, 0)
	if len(s.engine.members) != 0 || len(s.engine.pids) != 0 {
		t.Errorf("members %v and pids %v left behind", s.engine.members, s.engine.pids)
	}
}

func TestEventsWithoutAProcessOrAPayloadAreIgnored(t *testing.T) {
	s := newSensor(Options{})
	var zero domain.ProcKey
	s.none(t,
		forkEv(zero, initKey, netAll),
		execEv(zero, initKey, "/bin/sh", netAll),
		snapEv(zero, initKey, "/bin/sh", netAll),
		exitEv(zero),
		domain.Event{Kind: domain.KindFork},
		domain.Event{Kind: domain.KindExec},
		domain.Event{Kind: domain.KindSnapshot},
		domain.Event{Kind: domain.KindExit},
		domain.Event{Kind: domain.KindLoss, Loss: &domain.Loss{}},
		domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 1, Path: "/"}},
		domain.Event{Kind: domain.KindCgroupGone, CgroupGone: &domain.CgroupGone{ID: 1}},
		domain.Event{},
		// A payload that is not the one of the kind.
		domain.Event{Kind: domain.KindExit, Exec: execEv(shKey, initKey, "/bin/sh", netAll).Exec},
	)
	s.check(t, Stats{}, 0)
}

// ignorant is a process table that knows nothing.
type ignorant struct{}

// Get finds nothing.
func (ignorant) Get(domain.ProcKey) (proctable.Entry, bool) { return proctable.Entry{}, false }

// Lineage returns nothing.
func (ignorant) Lineage(domain.ProcKey) []proctable.Entry { return nil }

func TestAProcessTheTableDoesNotHoldIsStillReported(t *testing.T) {
	e := New(ignorant{}, Options{})
	got := e.Apply(execEv(shKey, initKey, "/bin/sh", netAll))
	if len(got) != 1 {
		t.Fatalf("%d alerts, want one", len(got))
	}
	a := got[0]
	if a.Filename != "/bin/sh" || a.Severity != SeverityCritical || a.Lineage != nil || a.Complete || a.ExePath != "" {
		t.Errorf("alert = %+v", a)
	}
}

func TestOptionsThatAreNotPositiveMeanTheDefaults(t *testing.T) {
	for _, n := range []int{0, -1} {
		e := New(ignorant{}, Options{MaxIncidents: n, MaxMembers: n})
		if e.maxIncidents != 4096 || e.maxMembers != 65536 {
			t.Errorf("bounds for %d = %d, %d", n, e.maxIncidents, e.maxMembers)
		}
	}
}

func TestTheSameStreamGivesTheSameAlerts(t *testing.T) {
	stream := append(prelude(),
		shellAt(1), shellAt(2), shellAt(3),
		forkEv(kidKey, root(1), quiet),
		forkEv(grdKey, root(2), netAll),
		again(1),
		execEv(kidKey, root(1), "/bin/sh", netAll),
		exitEv(root(2)), exitEv(grdKey),
		execEv(otherKey, shKey, "/usr/bin/nc", netOut),
		execEv(otherKey, shKey, "/bin/sh", netIn),
		shellAt(4), shellAt(5),
	)
	play := func() ([]Alert, Stats) {
		s := newSensor(Options{MaxIncidents: 3, MaxMembers: 4})
		var all []Alert
		for _, ev := range stream {
			all = append(all, s.apply(ev)...)
		}
		return all, s.engine.Stats()
	}
	first, firstStats := play()
	for range 20 {
		next, nextStats := play()
		if !reflect.DeepEqual(first, next) || firstStats != nextStats {
			t.Fatalf("two runs differ: %+v %+v\nand %+v %+v", first, firstStats, next, nextStats)
		}
	}
	if len(first) == 0 || !slices.ContainsFunc(first, func(a Alert) bool { return a.Peer != netip.AddrPort{} }) {
		t.Fatal("test bug: the stream raises nothing worth comparing")
	}
}

// running sets the file that the process of a fork, exec or snapshot runs, one
// that only root can change, and the control group of the prelude.
func running(ev domain.Event, file domain.FileID) domain.Event {
	var p *domain.Process
	switch {
	case ev.Fork != nil:
		p = &ev.Fork.Process
	case ev.Exec != nil:
		p = &ev.Exec.Process
	default:
		p = &ev.Snapshot.Process
	}
	p.Exe, p.ExeOwner, p.ExeMode, p.CgroupID = file, 0, trustedMode, 7
	return ev
}

// toolInContainer returns the exceptions that cover the tool in the container
// of the prelude.
func toolInContainer(t *testing.T) *Exceptions {
	t.Helper()
	return exceptionSet(t, covering(func(ex *Exception) { ex.Cgroup = groupPath }))
}

func TestAnExceptedFindingRaisesNothingAndOpensNoIncident(t *testing.T) {
	stream := append(prelude(),
		running(execEv(kidKey, shKey, "/usr/bin/tool", netAll), toolFile),
		// What an excepted process starts is not under suspicion.
		running(forkEv(grdKey, kidKey, quiet), toolFile),
	)

	x := toolInContainer(t)
	s := newSensor(Options{Exceptions: x})
	s.none(t, stream...)
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Excepted: 1, Asked: 1}, 0)
	if len(s.engine.members) != 0 || len(s.engine.pids) != 0 {
		t.Errorf("members %v and pids %v of an excepted finding", s.engine.members, s.engine.pids)
	}
	if got, want := x.Hits(), []Hit{{ID: "tool", Count: 1}}; !slices.Equal(got, want) {
		t.Errorf("Hits() = %v, want %v", got, want)
	}

	// The same stream without the exception is an alert.
	plain := newSensor(Options{})
	var alerts []Alert
	for _, ev := range stream {
		alerts = append(alerts, plain.apply(ev)...)
	}
	if len(alerts) != 1 || alerts[0].Process.Key != kidKey {
		t.Fatalf("alerts without exceptions = %+v, want one on the tool", alerts)
	}
	plain.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 1}, 1)
}

func TestEveryKindOfProcessEventCanBeExcepted(t *testing.T) {
	s := newSensor(Options{Exceptions: toolInContainer(t)})
	s.none(t, prelude()...)
	s.none(t,
		running(snapEv(kidKey, shKey, "/usr/bin/tool", netAll), toolFile),
		running(forkEv(grdKey, kidKey, netAll), toolFile),
		running(execEv(otherKey, shKey, "/usr/bin/tool", netAll), toolFile),
	)
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Excepted: 3, Asked: 1}, 0)
}

func TestAnExceptedProcessThatGoesBeyondTheExceptionAlerts(t *testing.T) {
	s := newSensor(Options{Exceptions: toolInContainer(t)})
	s.none(t, prelude()...)
	s.none(t, running(execEv(kidKey, shKey, "/usr/bin/tool", netAll), toolFile))

	got := s.one(t, running(execEv(kidKey, shKey, "/bin/sh", netAll), otherFile))
	if got.Incident != 1 || got.Change != Opened || got.Root != kidKey || got.Signals != 1 {
		t.Errorf("alert = %+v, want incident 1 opened by the shell", got)
	}
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Excepted: 1, Asked: 1}, 1)
}

func TestAnExceptedFindingAddsNothingToAnIncident(t *testing.T) {
	s := newSensor(Options{Exceptions: toolInContainer(t)})
	s.none(t, prelude()...)
	s.one(t, running(execEv(shKey, initKey, "/usr/bin/nc", netIn), otherFile))

	// The child was never seen being created, so only a signal would tie it to
	// the incident of its creator.
	s.none(t, running(execEv(kidKey, shKey, "/usr/bin/tool", netAll), toolFile))
	if _, held := s.engine.members[kidKey]; held {
		t.Error("an excepted finding made its process a member")
	}
	// The one question is about the shell of the prelude, which reads from a
	// terminal. It is not answered.
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Excepted: 1, Asked: 1}, 1)
	s.none(t, exitEv(shKey))
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Closed: 1, Excepted: 1, Asked: 1}, 0)
}

// imageEv returns an execution of the path filename that reached a file called
// image.
func imageEv(k, parent domain.ProcKey, filename, image string, stdio [3]domain.Descriptor) domain.Event {
	ev := execEv(k, parent, filename, stdio)
	ev.Exec.ExeName = image
	return ev
}

func TestWhatRunsIsTheImageWhenItsNameIsKnownAndThePathOtherwise(t *testing.T) {
	tests := []struct {
		name, image, filename, want string
	}{
		{name: "a link to a shell", image: "bash", filename: "/tmp/worker", want: "bash"},
		{name: "a script of a versioned interpreter", image: "python3.12", filename: "/tmp/job", want: "python3.12"},
		{name: "busybox", image: "busybox", filename: "/bin/sh", want: "busybox"},
		{name: "a shell started by the name of another", image: "bash", filename: "/usr/bin/php", want: "bash"},
		{name: "a shell and no path", image: "bash", want: "bash"},
		{name: "a copy under its own name", image: "worker", filename: "/tmp/worker", want: "/tmp/worker"},
		{name: "awk under a name of its own", image: "mawk", filename: "/usr/bin/awk", want: "/usr/bin/awk"},
		{name: "a file in memory", image: "memfd:bash", filename: "/proc/self/fd/3", want: "/proc/self/fd/3"},
		{name: "no image name", filename: "/bin/sh", want: "/bin/sh"},
		{name: "an unknown image and no path", image: "worker"},
		{name: "nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := whatRuns(tt.image, tt.filename); got != tt.want {
				t.Errorf("whatRuns(%q, %q) = %q, want %q", tt.image, tt.filename, got, tt.want)
			}
		})
	}
}

func TestTheNameOfTheImageDecidesHowUrgentAnExecutionIs(t *testing.T) {
	const named = "the program is named like a shell or a script interpreter: "
	tests := []struct {
		name, filename, image string
		severity              Severity
		says                  string
	}{
		{name: "a link to a shell", filename: "/tmp/updater", image: "sh", severity: SeverityCritical, says: "sh"},
		{name: "a copy under another name", filename: "/tmp/updater", image: "updater", severity: SeverityHigh},
		{name: "no image name", filename: "/bin/sh", severity: SeverityCritical, says: "sh"},
		{name: "a script", filename: "/tmp/job", image: "bash", severity: SeverityCritical, says: "bash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			got := s.one(t, imageEv(kidKey, shKey, tt.filename, tt.image, netAll))
			if got.Rule != DirectShell || got.Severity != tt.severity {
				t.Errorf("rule %s, severity %s, want R1 %s", got.Rule, got.Severity, tt.severity)
			}
			if got.Filename != tt.filename || got.ExeName != tt.image {
				t.Errorf("Filename %q, ExeName %q, want %q and %q", got.Filename, got.ExeName, tt.filename, tt.image)
			}
			var reason string
			for _, r := range got.Reasons {
				if name, ok := strings.CutPrefix(r, named); ok {
					reason = name
				}
			}
			if reason != tt.says {
				t.Errorf("reasons = %q, want the program named %q", got.Reasons, tt.says)
			}
		})
	}
}

func TestABusyBoxBinaryIsJudgedByTheProgramItWasAskedToBe(t *testing.T) {
	const named = "the program is named like a shell or a script interpreter: "
	tests := []struct {
		name, filename string
		args           []string
		severity       Severity
		says           string
	}{
		{name: "nc behind a link", filename: "/bin/nc", args: []string{"nc", "10.0.0.9", "4444"}, severity: SeverityHigh},
		{name: "sh behind a link", filename: "/bin/sh", args: []string{"sh", "-i"}, severity: SeverityCritical, says: "sh"},
		{name: "sh on the command line", filename: "/bin/busybox", args: []string{"busybox", "sh"}, severity: SeverityCritical, says: "sh"},
		{name: "nc on the command line", filename: "/bin/busybox", args: []string{"busybox", "nc", "-l"}, severity: SeverityHigh},
		{name: "itself again, called sh", filename: "/proc/self/exe", args: []string{"sh"}, severity: SeverityCritical, says: "sh"},
		{name: "arguments that are not known", filename: "/bin/nc", severity: SeverityCritical, says: "busybox"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			ev := imageEv(kidKey, shKey, tt.filename, "busybox", netAll)
			ev.Exec.Args = tt.args
			got := s.one(t, ev)
			if got.Rule != DirectShell || got.Severity != tt.severity {
				t.Errorf("rule %s, severity %s, want R1 %s", got.Rule, got.Severity, tt.severity)
			}
			var reason string
			for _, r := range got.Reasons {
				if name, ok := strings.CutPrefix(r, named); ok {
					reason = name
				}
			}
			if reason != tt.says {
				t.Errorf("reasons = %q, want the program named %q", got.Reasons, tt.says)
			}
		})
	}
}

func TestAForkedChildOfABusyBoxBinaryIsJudgedByWhatItsCreatorWasAskedToBe(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		severity Severity
	}{
		{name: "a shell", args: []string{"sh"}, severity: SeverityCritical},
		{name: "another applet", args: []string{"httpd", "-f"}, severity: SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			ev := imageEv(shKey, initKey, "/bin/"+tt.args[0], "busybox", [3]domain.Descriptor{})
			ev.Exec.Args = tt.args
			s.none(t, ev)
			got := s.one(t, forkEv(kidKey, shKey, netAll))
			if got.Severity != tt.severity || got.Trigger != domain.KindFork {
				t.Errorf("severity %s on a %s, want %s on a fork", got.Severity, got.Trigger, tt.severity)
			}
		})
	}
}

func TestAForkedChildIsJudgedByTheImageOfItsCreator(t *testing.T) {
	tests := []struct {
		name, image string
		severity    Severity
	}{
		{name: "a link to a shell", image: "bash", severity: SeverityCritical},
		{name: "a copy under another name", image: "worker", severity: SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.none(t, imageEv(shKey, initKey, "/tmp/worker", tt.image, [3]domain.Descriptor{}))
			got := s.one(t, forkEv(kidKey, shKey, netAll))
			if got.Severity != tt.severity || got.Trigger != domain.KindFork {
				t.Errorf("severity %s on a %s, want %s on a fork", got.Severity, got.Trigger, tt.severity)
			}
			if got.ExeName != tt.image || got.Filename != "/tmp/worker" {
				t.Errorf("ExeName %q, Filename %q, want those of the creator", got.ExeName, got.Filename)
			}
		})
	}
}

func TestAnAlertSaysWhatDidNotFit(t *testing.T) {
	cutExec := func(fds [3]domain.Descriptor) domain.Event {
		ev := execEv(kidKey, shKey, "/usr/bin/bash", fds)
		ev.Exec.FilenameTruncated, ev.Exec.ArgsTruncated = true, true
		return ev
	}
	tests := []struct {
		name   string
		events []domain.Event
		last   domain.Event
		cut    bool
	}{
		{name: "from the execution", last: cutExec(netAll), cut: true},
		{name: "from the table", events: []domain.Event{cutExec(quiet)}, last: codeEv(kidKey), cut: true},
		{name: "inside another execution", events: []domain.Event{cutExec(quiet)}, last: codeEv(kidKey, duringExec)},
		{name: "a whole execution", last: execEv(kidKey, shKey, "/usr/bin/bash", netAll)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.none(t, tt.events...)
			got := s.one(t, tt.last)
			if got.FilenameTruncated != tt.cut || got.ArgsTruncated != tt.cut {
				t.Errorf("filename cut %t and arguments cut %t, want both %t", got.FilenameTruncated, got.ArgsTruncated, tt.cut)
			}
		})
	}
}
