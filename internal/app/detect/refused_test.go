/*
 * @file refused_test.go
 * @brief Tests of what the engine does with an execution that the kernel side refused: the alert it raises, how
 *        the refusals of one incident are counted, and the names that the kernel side is given.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// refusedEv returns the refusal of file, whose image is called name, to a
// process that runs asker.
func refusedEv(k, parent domain.ProcKey, file, name, asker string, stdio [3]domain.Descriptor) domain.Event {
	return domain.Event{Kind: domain.KindRefused, Refused: &domain.Refused{
		Process: proc(k, parent, "asker", stdio), Filename: file, Name: name, Asker: asker,
		ByFile: named(name), ByAsker: named(asker),
	}}
}

// named reports whether a name is that of a shell or a script interpreter.
func named(name string) bool {
	_, ok := interpreter(name)
	return ok
}

func TestARefusalOpensAnIncidentThatSaysSo(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	// The child of the shell had no connection when it was created.
	created := forkEv(kidKey, shKey, quiet)
	created.Fork.CgroupID = 7
	s.none(t, created)

	ev := stamped(refusedEv(kidKey, shKey, "/bin/sh", "dash", "nc", netAll))
	got := s.one(t, ev)

	want := wantAlert(domain.KindRefused, ev.Refused.Process)
	want.Reasons = []string{
		"standard input and output are a TCP socket connected to 10.0.0.9 port 4444",
		"the program it asked to run is named like a shell or a script interpreter: dash",
		"the execution was refused",
	}
	want.Refused, want.Refusals = ev.Refused, 1
	// The process still runs what it ran: the shell of the prelude.
	want.ExePath = "/bin/bash"
	want.Lineage = lineageBelowShell(Ancestor{Key: kidKey, Comm: "forked", ExePath: "/bin/bash"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("alert =\n%+v\nwant\n%+v", got, want)
	}
	// The question is of the second detection, about the copy of the shell.
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1, Refused: 1, Asked: 1}, 1)
}

func TestTheRefusalsOfAnIncidentAreToldOnceAndCounted(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)

	// A shell took a connection and created a process, which is critical by
	// itself. Then that process asks for a program and is refused.
	opened := s.one(t, forkEv(kidKey, shKey, netAll))
	if opened.Change != Opened || opened.Severity != SeverityCritical || opened.Refused != nil || opened.Refusals != 0 {
		t.Fatalf("first alert = %s %s, refused %v", opened.Change, opened.Severity, opened.Refused)
	}
	first := s.one(t, refusedEv(kidKey, shKey, "/usr/bin/id", "id", "bash", netAll))
	if first.Change != Refused || first.Incident != opened.Incident || first.Refusals != 1 || first.Refused == nil ||
		first.Severity != SeverityCritical || first.Signals != 2 {
		t.Errorf("alert of the refusal = %s in incident %d, %d refusal(s), %d signal(s)", first.Change, first.Incident, first.Refusals, first.Signals)
	}
	if want := "the program is named like a shell or a script interpreter: bash"; first.Reasons[1] != want || first.Reasons[2] != executionRefused {
		t.Errorf("reasons = %q", first.Reasons)
	}

	// The next ones, of the same process or of another of the incident, are
	// counted and not told.
	s.none(t,
		refusedEv(kidKey, shKey, "/usr/bin/id", "id", "bash", netAll),
		forkEv(grdKey, kidKey, netAll),
		refusedEv(grdKey, kidKey, "/usr/bin/whoami", "whoami", "bash", netAll),
	)
	if got := s.engine.Stats(); got.Signals != 5 || got.Alerts != 2 || got.Opened != 1 || got.Refused != 3 {
		t.Errorf("Stats() = %+v, want 5 signals, 2 alerts, 1 incident and 3 refusals", got)
	}

}

func TestEverySignalOfARefusalCarriesTheCount(t *testing.T) {
	var seen []Alert
	s := newSensor(Options{OnSignal: func(a Alert) { seen = append(seen, a) }})
	s.none(t, prelude()...)
	s.one(t, refusedEv(kidKey, shKey, "/bin/sh", "sh", "nc", netAll))
	s.none(t, refusedEv(kidKey, shKey, "/bin/sh", "sh", "nc", netAll))
	if len(seen) != 2 || seen[0].Refusals != 1 || seen[1].Refusals != 2 || seen[1].Change != 0 || seen[1].Refused == nil {
		t.Errorf("signals = %+v, want two that count 1 and 2 refusals", seen)
	}
}

func TestTheRefusalsOfTheCopiesOfOneShellAreToldOnce(t *testing.T) {
	// The shell of the prelude took a connection, which no event says. Every
	// command it is given runs in a copy of it, and each copy is an incident.
	s := newSensor(Options{})
	s.none(t, prelude()...)
	if a := s.one(t, forkEv(kidKey, shKey, netAll)); a.Change != Opened {
		t.Fatalf("first copy: %s", a.Change)
	}
	if a := s.one(t, refusedEv(kidKey, shKey, "/usr/bin/id", "id", "bash", netAll)); a.Change != Refused {
		t.Fatalf("first refusal: %s", a.Change)
	}
	s.none(t, exitEv(kidKey))

	second := s.one(t, forkEv(grdKey, shKey, netAll))
	if second.Change != Opened || second.Incident == 1 {
		t.Fatalf("second copy: %s in incident %d", second.Change, second.Incident)
	}
	// Told for the first copy: counted for this one.
	s.none(t, refusedEv(grdKey, shKey, "/usr/bin/id", "id", "bash", netAll), exitEv(grdKey))
	if got := s.engine.Stats(); got.Refused != 2 || got.Alerts != 3 {
		t.Errorf("Stats() = %+v, want 2 refusals in 3 alerts", got)
	}

	// Another shell is another story, and so is a process that comes after
	// the shell ended with the same key.
	s.none(t, snapEv(otherKey, initKey, "/bin/bash", quiet))
	third := key(30, 300)
	s.one(t, forkEv(third, otherKey, netAll))
	if a := s.one(t, refusedEv(third, otherKey, "/usr/bin/id", "id", "bash", netAll)); a.Change != Refused {
		t.Errorf("the refusal below another shell: %s", a.Change)
	}
	s.none(t, exitEv(shKey), exitEv(third))
	fourth := key(31, 310)
	s.one(t, forkEv(fourth, shKey, netAll))
	// The table no longer knows what the creator ran, so this one makes the
	// incident worse. What matters is that it is told.
	if a := s.one(t, refusedEv(fourth, shKey, "/usr/bin/id", "id", "bash", netAll)); a.Refused == nil {
		t.Errorf("the refusal after the shell ended: %s without what was refused", a.Change)
	}
}

func TestSoManyShellsWithRefusalsAreRememberedAndNoMore(t *testing.T) {
	e := New(ignorant{}, Options{})
	for i := range maxRefusing {
		if e.toldRefused(key(uint32(i+1), 1)) { //nolint:gosec // small test numbers
			t.Fatalf("process %d was told before", i)
		}
	}
	if !e.toldRefused(key(1, 1)) || len(e.refusing) != maxRefusing {
		t.Errorf("%d remembered, want %d and the first among them", len(e.refusing), maxRefusing)
	}
	// One more, and they are forgotten: an alert more, none less.
	if e.toldRefused(key(5000, 1)) || len(e.refusing) != 1 || e.toldRefused(key(1, 1)) {
		t.Errorf("%d remembered after the bound", len(e.refusing))
	}
	// A process whose parent is not known is never remembered.
	first := e.toldRefused(domain.ProcKey{})
	if again := e.toldRefused(domain.ProcKey{}); first || again {
		t.Error("a process with no parent known was remembered")
	}
}

func TestARefusalThatMakesAnIncidentWorseEscalatesIt(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	// A program that is not a shell, on a connection: high.
	if a := s.one(t, execEv(kidKey, shKey, "/usr/bin/nc", netAll)); a.Severity != SeverityHigh {
		t.Fatalf("first alert = %s, want high", a.Severity)
	}
	a := s.one(t, refusedEv(kidKey, shKey, "/bin/sh", "sh", "nc", netAll))
	if a.Change != Escalated || a.Severity != SeverityCritical || a.Refused == nil || a.Refusals != 1 {
		t.Errorf("alert = %s %s with %d refusal(s), want escalated critical with 1", a.Change, a.Severity, a.Refusals)
	}
}

func TestARefusalIsToldEvenWhenTheRuleWouldFindNothing(t *testing.T) {
	// The two sides read the same descriptors by the same rule. If they ever
	// disagree, what the kernel side did is still said.
	s := newSensor(Options{})
	s.none(t, prelude()...)
	a := s.one(t, refusedEv(kidKey, shKey, "/bin/sh", "sh", "nc", quiet))
	if a.Rule != DirectShell || a.Severity != SeverityHigh || !slices.Equal(a.Reasons, []string{executionRefused}) || a.Refused == nil {
		t.Errorf("alert = %s %s %q", a.Rule, a.Severity, a.Reasons)
	}
}

func TestARefusalIsNotSilencedByAnException(t *testing.T) {
	// The kernel side lets through every program that an exception names. A
	// refusal that happened anyway is always told.
	s := newSensor(Options{Exceptions: toolInContainer(t)})
	s.none(t, prelude()...)
	// The same process running the tool raises nothing: the exception covers it.
	s.none(t, running(execEv(kidKey, shKey, "/usr/bin/tool", netAll), toolFile))
	ev := refusedEv(kidKey, shKey, "/bin/sh", "sh", "tool", netAll)
	ev.Refused.Exe, ev.Refused.ExeMode, ev.Refused.CgroupID = toolFile, trustedMode, 7
	if a := s.one(t, ev); a.Refused == nil {
		t.Errorf("alert = %+v", a)
	}
	if got := s.engine.Stats().Excepted; got != 1 {
		t.Errorf("%d signal(s) excepted, want only the execution of the tool", got)
	}
}

func TestARefusalWithoutAProcessOrAPayloadIsIgnored(t *testing.T) {
	s := newSensor(Options{})
	s.none(t,
		domain.Event{Kind: domain.KindRefused},
		refusedEv(domain.ProcKey{}, initKey, "/bin/sh", "sh", "nc", netAll),
	)
	s.check(t, Stats{}, 0)
}

func TestTheNamesGivenToTheKernelSide(t *testing.T) {
	names := NamedShells()
	if !slices.IsSorted(names) || len(names) != len(shells)-1 {
		t.Errorf("%d names, sorted %t; want the %d shells that are not many programs in one, in order",
			len(names), slices.IsSorted(names), len(shells)-1)
	}
	for _, name := range names {
		// The key of the kernel side holds 16 bytes.
		if !named(name) || name == multicall || len(name) > 16 || name == "" {
			t.Errorf("%q cannot be given to the kernel side", name)
		}
	}
	if !named(multicall) {
		t.Errorf("%q is not in the list of the engine, so there is nothing to leave out", multicall)
	}
	for _, name := range []string{"sh", "bash", "dash", "python", "perl"} {
		if !slices.Contains(names, name) {
			t.Errorf("%q is missing", name)
		}
	}
}

func TestTheFilesThatTheExceptionsOfARuleName(t *testing.T) {
	var none *Exceptions
	if got := none.Files(DirectShell); got != nil {
		t.Errorf("Files of no exceptions = %v", got)
	}
	x := exceptionSet(t,
		covering(),
		covering(func(ex *Exception) { ex.ID = "again" }),
		covering(func(ex *Exception) { ex.ID = "other-rule"; ex.Rule = RelayedShell; ex.Executable.File = otherFile }),
		covering(func(ex *Exception) { ex.ID = "runner"; ex.Executable.File = runnerFile }),
	)
	if got, want := x.Files(DirectShell), []domain.FileID{toolFile, runnerFile}; !slices.Equal(got, want) {
		t.Errorf("Files(R1) = %v, want %v", got, want)
	}
	if got, want := x.Files(RelayedShell), []domain.FileID{otherFile}; !slices.Equal(got, want) {
		t.Errorf("Files(R2) = %v, want %v", got, want)
	}
	if got := x.Files(ForeignCode); got != nil {
		t.Errorf("Files(P3) = %v, want none", got)
	}
}
