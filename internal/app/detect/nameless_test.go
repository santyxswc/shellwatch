/*
 * @file nameless_test.go
 * @brief Tests of X1: which executions of a file with no name are a finding and how severe, and what the engine
 *        does with them, with the program that asked and with an exception that names it.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Words the reasons of X1 are made of.
const (
	inMemory  = "the file it runs was never in a directory: it is in the memory of the machine, as one of memfd_create"
	noName    = "the file it runs had no name in any directory when it was executed: it was removed, or never given one"
	noLooking = "nobody can go and look at that file, and nothing of it is left when the process ends"
	itsCopy   = "it has the size of the program that asked for it, which only root can change: a program that runs a copy of itself"
)

// The files of the tests of X1: the one in memory, and the program that asks.
var (
	memoryFile = domain.FileID{Dev: 1, Ino: 3}
	askerFile  = domain.FileID{Dev: 8, Ino: 800}
)

// asker returns a program of root, of the given size, that asks for an
// execution.
func asker(size uint64) proctable.Image {
	return proctable.Image{Exe: askerFile, ExeSize: size, ExeMode: trustedMode, ExeName: "runc", ExePath: "/usr/bin/runc"}
}

func TestWhichExecutionsOfAFileWithNoNameAreAFinding(t *testing.T) {
	unknown := proctable.Image{}
	of := func(owner, mode uint32) proctable.Image {
		was := asker(5000)
		was.ExeOwner, was.ExeMode = owner, mode
		return was
	}
	tests := []struct {
		name      string
		nameless  bool
		anonymous bool
		kernel    bool
		file      domain.FileID
		size      uint64
		was       proctable.Image
		severity  Severity // zero when there is no finding
		copied    bool
	}{
		{name: "a file with a name", file: memoryFile, size: 900, was: asker(5000)},
		{name: "a file with a name and the size of the asker", file: memoryFile, size: 5000, was: asker(5000)},
		{name: "a file in memory", nameless: true, anonymous: true, file: memoryFile, size: 900, was: asker(5000), severity: SeverityHigh},
		{name: "a file that was removed", nameless: true, file: memoryFile, size: 900, was: asker(5000), severity: SeverityMedium},
		{name: "a file in memory and nobody known to ask", nameless: true, anonymous: true, file: memoryFile, size: 900, was: unknown, severity: SeverityHigh},
		{name: "a thread of the kernel", nameless: true, anonymous: true, kernel: true, file: memoryFile, size: 900, was: unknown},
		// The process runs again what it ran: an upgrade removed the file.
		{name: "the file that the process was running", nameless: true, file: askerFile, size: 5000, was: asker(5000)},
		{name: "that file with another size", nameless: true, file: askerFile, size: 900, was: asker(5000), severity: SeverityMedium},
		// A copy of the program that asked, as the runtimes of containers make.
		{name: "a copy in memory of a program of root", nameless: true, anonymous: true, file: memoryFile, size: 5000, was: asker(5000), severity: SeverityLow, copied: true},
		{name: "a removed copy of a program of root", nameless: true, file: memoryFile, size: 5000, was: asker(5000), severity: SeverityLow, copied: true},
		{name: "a copy of a program of a user", nameless: true, anonymous: true, file: memoryFile, size: 5000, was: of(1000, trustedMode), severity: SeverityHigh},
		{name: "a copy of a program that its group can write", nameless: true, anonymous: true, file: memoryFile, size: 5000, was: of(0, 0o100775), severity: SeverityHigh},
		{name: "a copy of a program that everybody can write", nameless: true, file: memoryFile, size: 5000, was: of(0, 0o100757), severity: SeverityMedium},
		{name: "two files of no size", nameless: true, anonymous: true, file: memoryFile, was: asker(0), severity: SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := &domain.Exec{
				Process:  domain.Process{Key: kidKey, Parent: shKey, Exe: tt.file, ExeSize: tt.size, KernelThread: tt.kernel},
				Nameless: tt.nameless, Anonymous: tt.anonymous,
			}
			got, ok := nameless(x, &tt.was)
			if tt.severity == 0 {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: NamelessProgram, severity: tt.severity, reasons: []string{noName, noLooking}}
			if tt.anonymous {
				want.reasons[0] = inMemory
			}
			if tt.copied {
				want.reasons = append(want.reasons, itsCopy)
			}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v (%v), want %+v", got, ok, want)
			}
		})
	}
}

// namelessEv returns the execution of a file in memory by the process of an
// earlier event, at a time of its own.
func namelessEv(k, parent domain.ProcKey, size uint64) domain.Event {
	ev := execEv(k, parent, "/proc/self/fd/3", quiet)
	ev.BootNs = 9000
	ev.Exec.Exe, ev.Exec.ExeSize, ev.Exec.ExeName = memoryFile, size, "memfd:x"
	ev.Exec.Nameless, ev.Exec.Anonymous = true, true
	return ev
}

// runner returns the execution of the program of root that will ask, 5000
// bytes long, by a child of the shell of the prelude.
func runner() domain.Event {
	ev := running(execEv(kidKey, shKey, "/usr/bin/runc", quiet), askerFile)
	ev.BootNs, ev.Exec.ExeSize, ev.Exec.ExeName = 8000, 5000, "runc"
	return ev
}

func TestTheAlertOfX1NamesTheProgramThatAsked(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	s.none(t, runner())

	a := s.one(t, namelessEv(kidKey, shKey, 900))

	want := asker(5000)
	if a.Rule != NamelessProgram || a.Severity != SeverityHigh || a.Change != Opened || a.Trigger != domain.KindExec {
		t.Errorf("rule %s, severity %s, change %s on %s", a.Rule, a.Severity, a.Change, a.Trigger)
	}
	if a.Asker == nil || *a.Asker != want {
		t.Errorf("asker = %+v, want %+v", a.Asker, want)
	}
	if a.Filename != "/proc/self/fd/3" || a.ExeName != "memfd:x" {
		t.Errorf("file %q, image %q", a.Filename, a.ExeName)
	}
}

func TestAProcessThatWasNotSeenBeforeHasNoAsker(t *testing.T) {
	s := newSensor(Options{})
	a := s.one(t, namelessEv(kidKey, shKey, 900))
	if a.Asker != nil || a.Severity != SeverityHigh {
		t.Errorf("asker = %+v, severity %s; want no asker, high", a.Asker, a.Severity)
	}
}

func TestARecordingFromBeforeX1RaisesNothingAboutIt(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	s.none(t, runner())
	// What an older sensor recorded says nothing about the names of the file.
	ev := namelessEv(kidKey, shKey, 900)
	ev.Exec.Nameless, ev.Exec.Anonymous = false, false
	s.none(t, ev)
}

func TestAFileWithNoNameOnAConnectionJoinsTheIncidentOfTheShell(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	s.none(t, runner())
	ev := namelessEv(kidKey, shKey, 900)
	ev.Exec.Stdio = netAll

	got := s.apply(ev)

	if len(got) != 2 {
		t.Fatalf("%d alerts, want that of the connection and that of the file: %+v", len(got), got)
	}
	first, second := got[0], got[1]
	if first.Rule != DirectShell || first.Change != Opened || first.Asker != nil {
		t.Errorf("the first alert: rule %s, change %s, asker %+v", first.Rule, first.Change, first.Asker)
	}
	if second.Rule != NamelessProgram || second.Change != Escalated || second.Incident != first.Incident ||
		second.Severity != SeverityHigh || !slices.Equal(second.Rules, []Rule{DirectShell, NamelessProgram}) {
		t.Errorf("the second alert: %+v", second)
	}
	if st := s.engine.Stats(); st.Signals != 2 || st.Alerts != 2 || st.Opened != 1 || s.engine.Open() != 1 {
		t.Errorf("Stats() = %+v with %d incident(s) open, want two signals and two alerts in one incident", st, s.engine.Open())
	}
}

// runcBelowShell returns an exception for X1 that names the program that asks,
// below the shell of the prelude.
func runcBelowShell(t *testing.T, rule Rule) *Exceptions {
	t.Helper()
	return exceptionSet(t, Exception{
		ID: "runc", Rule: rule, Reason: "the runtime runs a copy of itself",
		Executable:   Image{File: askerFile, Path: "/usr/bin/runc"},
		DescendsFrom: &Image{File: runnerFile, Path: "/bin/bash"},
	})
}

func TestAnExceptionForX1NamesTheProgramThatAsked(t *testing.T) {
	shell := func() domain.Event { return running(snapEv(shKey, initKey, "/bin/bash", quiet), runnerFile) }
	tests := []struct {
		name     string
		rule     Rule
		asker    func() domain.Event
		excepted bool
	}{
		{name: "the program that the exception names", rule: NamelessProgram, asker: runner, excepted: true},
		{name: "an exception for another rule", rule: DirectShell, asker: runner},
		{name: "another program", rule: NamelessProgram, asker: func() domain.Event {
			return running(execEv(kidKey, shKey, "/usr/bin/python3", quiet), otherFile)
		}},
		{name: "the program, changed so that its group can write it", rule: NamelessProgram, asker: func() domain.Event {
			ev := runner()
			ev.Exec.ExeMode = 0o100775
			return ev
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := runcBelowShell(t, tt.rule)
			s := newSensor(Options{Exceptions: x})
			s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), shell(), tt.asker())
			got := s.apply(namelessEv(kidKey, shKey, 900))
			if excepted := len(got) == 0; excepted != tt.excepted {
				t.Errorf("alerts = %+v, excepted %v, want %v", got, excepted, tt.excepted)
			}
			if hits := x.Hits(); (hits[0].Count == 1) != tt.excepted {
				t.Errorf("hits = %+v", hits)
			}
		})
	}
}

func TestAnExceptionForX1DoesNotCoverAProcessWithNoKnownAsker(t *testing.T) {
	x := runcBelowShell(t, NamelessProgram)
	s := newSensor(Options{Exceptions: x})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), running(snapEv(shKey, initKey, "/bin/bash", quiet), runnerFile))
	// The first thing that is seen of the process is the file with no name.
	if got := s.apply(namelessEv(kidKey, shKey, 900)); len(got) != 1 {
		t.Errorf("%d alerts, want 1: %+v", len(got), got)
	}
}

// copies plays a program of root in a control group that runs a file with no
// name, as new processes each time, and returns the alerts. Every run has a file
// of its own, of the given size.
func copies(s sensor, n int, size uint64) []Alert {
	parent, child := key(uint32(3000+2*n), uint64(3000+2*n)), key(uint32(3001+2*n), uint64(3001+2*n)) //nolint:gosec // small test numbers
	up := execEv(parent, initKey, "/usr/bin/dockerd", quiet)
	up.Exec.Args, up.Exec.Exe, up.Exec.CgroupID = []string{"dockerd"}, domain.FileID{Dev: 8, Ino: 20}, 7
	runs := running(execEv(child, parent, "/usr/bin/runc", quiet), askerFile)
	runs.BootNs, runs.Exec.ExeSize, runs.Exec.ExeName, runs.Exec.CgroupID = uint64(10*n), 5000, "runc", 7 //nolint:gosec // small test numbers
	runs.Exec.Args = []string{"runc", "run"}
	again := namelessEv(child, parent, size)
	again.BootNs, again.Exec.CgroupID = uint64(10*n+1), 7        //nolint:gosec // small test numbers
	again.Exec.Exe = domain.FileID{Dev: 1, Ino: uint64(100 + n)} //nolint:gosec // small test numbers
	again.Exec.Args = []string{"runc", "init"}
	var alerts []Alert
	for _, ev := range []domain.Event{up, runs, again, exitEv(child), exitEv(parent)} {
		alerts = append(alerts, s.apply(ev)...)
	}
	return alerts
}

func TestACopyOfTheSameProgramIsCountedAfterTheThirdThoughItsFileIsAnotherEachTime(t *testing.T) {
	s := routineSensor(t)
	var written []uint64
	for n := 1; n <= 100; n++ {
		for _, a := range copies(s, n, 5000) {
			if a.Rule != NamelessProgram || a.Severity != SeverityLow {
				t.Fatalf("run %d: %s by %s, want low by %s", n, a.Severity, a.Rule, NamelessProgram)
			}
			written = append(written, a.Times)
		}
	}
	if want := []uint64{1, 2, 3, 10, 100}; !slices.Equal(written, want) {
		t.Errorf("written = %v, want %v", written, want)
	}
}

func TestAFileWithNoNameThatIsNotACopyIsWrittenEveryTime(t *testing.T) {
	s := routineSensor(t)
	for n := 1; n <= 10; n++ {
		got := copies(s, n, 900)
		if len(got) != 1 || got[0].Severity != SeverityHigh || got[0].Change != Opened {
			t.Fatalf("run %d: alerts = %+v, want one that is high", n, got)
		}
	}
}
