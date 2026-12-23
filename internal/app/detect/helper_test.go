/*
 * @file helper_test.go
 * @brief Tests of P5: which programs the kernel starts by itself are a finding, and what the engine does
 *        with them and with what the kernel was set up to start.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// kworker is a parent that a helper of the kernel may have.
var kworker = key(9, 2)

// helperEv returns the execution of a program that the kernel started by itself.
func helperEv(k domain.ProcKey, filename string, fds [3]domain.Descriptor) domain.Event {
	ev := execEv(k, kworker, filename, fds)
	ev.Exec.Helper = true
	return ev
}

// configured is a kernel set up to start these two programs.
func configured() domain.Event {
	return domain.Event{Kind: domain.KindHelpers, Helpers: &domain.Helpers{
		Paths: []string{"/sbin/modprobe", "/usr/lib/systemd/systemd-coredump"},
	}}
}

// Words the reasons of P5 are made of.
const (
	byKernel   = "the kernel started it by itself, as root, and not at the request of any process"
	notSetUp   = "it is not one of the programs that the kernel was set up to start when the sensor did"
	isShell    = "what it runs is a shell or another interpreter, or a script for one"
	aboutToRun = "the kernel is about to start it by itself, as root, and not at the request of any process"
)

func TestWhichProgramsTheKernelStartsAreUnexpected(t *testing.T) {
	expected := helperSet(configured().Helpers)
	tests := []struct {
		name            string
		byProcess       bool // started at the request of a process
		filename, image string
		truncated       bool
		severity        Severity // zero when there is no finding
	}{
		{name: "a configured one", filename: "/sbin/modprobe"},
		{name: "another configured one", filename: "/usr/lib/systemd/systemd-coredump"},
		{name: "one the kernel has built in", filename: "/sbin/request-key"},
		{name: "one that a process started", byProcess: true, filename: "/tmp/evil"},
		{name: "a shell that a process started", byProcess: true, filename: "/bin/sh"},
		{name: "a program of nobody", filename: "/tmp/evil", severity: SeverityHigh},
		{name: "a configured name in another place", filename: "/tmp/modprobe", severity: SeverityHigh},
		{name: "no path", severity: SeverityHigh},
		{name: "a cut path equal to a configured one", filename: "/sbin/modprobe", truncated: true, severity: SeverityHigh},
		{name: "a shell", filename: "/bin/sh", severity: SeverityCritical},
		{name: "an interpreter with a version", filename: "/usr/bin/python3.12", severity: SeverityCritical},
		{name: "a script for a shell", filename: "/tmp/run", image: "bash", severity: SeverityCritical},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := &domain.Exec{
				Process: domain.Process{Key: kidKey, Parent: kworker}, Filename: tt.filename, ExeName: tt.image,
				FilenameTruncated: tt.truncated, Helper: !tt.byProcess,
			}
			got, ok := unexpectedHelper(x, expected)
			if tt.severity == 0 {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: UnexpectedHelper, severity: tt.severity, reasons: []string{byKernel, notSetUp}}
			if tt.severity == SeverityCritical {
				want.reasons = append(want.reasons, isShell)
			}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
			}
			if got, ok := unexpectedHelper(x, nil); ok {
				t.Errorf("finding = %+v with nothing known, want none", got)
			}
		})
	}
}

func TestWhichFilesAHelperMustNotRun(t *testing.T) {
	const suffix = ": somebody else decides what the kernel runs"
	tests := []struct {
		name               string
		owner, group, mode uint32
		why                string // empty when there is no finding
	}{
		{name: "of root", mode: 0o100755},
		{name: "of a user", owner: 1000, mode: 0o100755, why: "that file belongs to user 1000, and not to root"},
		{name: "that every user can write", mode: 0o100757, why: "every user can write to that file"},
		{name: "that a group can write", group: 50, mode: 0o100775, why: "every user of group 50 can write to that file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := foreignHelper(&domain.Code{Owner: tt.owner, Group: tt.group, Mode: tt.mode, Helper: true})
			if tt.why == "" {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: UnexpectedHelper, severity: SeverityCritical, reasons: []string{aboutToRun, tt.why + suffix}}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
			}
		})
	}
}

func TestTheRuleOfUnexpectedHelpersIsDescribed(t *testing.T) {
	info := UnexpectedHelper.Info()
	if info.Name != "unexpected-helper" || info.Summary == "" || !slices.Equal(info.Techniques, []string{"T1068", "T1611"}) {
		t.Errorf("Info() = %+v", info)
	}
}

// helperCodeEv returns the event of a helper about to run a file of a user.
func helperCodeEv(k domain.ProcKey) domain.Event {
	return codeEv(k, func(c *domain.Code) {
		c.Parent, c.Helper, c.Executed, c.Giver = kworker, true, true, domain.Program{}
	})
}

func TestAnUnexpectedHelperIsRaisedOnceTheHelpersAreKnown(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, helperEv(kidKey, "/tmp/evil", quiet))
	s.none(t, configured(), helperEv(key(12, 1), "/sbin/modprobe", quiet))
	s.none(t, execEv(key(14, 1), kworker, "/tmp/evil", quiet))
	got := s.one(t, helperEv(key(13, 1), "/tmp/evil", quiet))
	if got.Rule != UnexpectedHelper || got.Severity != SeverityHigh || got.Filename != "/tmp/evil" || got.Change != Opened {
		t.Errorf("alert = %+v", got)
	}
}

func TestASecondListOfHelpersReplacesTheFirst(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, configured(), domain.Event{Kind: domain.KindHelpers, Helpers: &domain.Helpers{Paths: []string{"/tmp/evil"}}})
	s.none(t, helperEv(kidKey, "/tmp/evil", quiet), helperEv(key(12, 1), "/sbin/request-key", quiet))
	s.one(t, helperEv(key(13, 1), "/sbin/modprobe", quiet))
	s.none(t, domain.Event{Kind: domain.KindHelpers})
	s.check(t, Stats{Signals: 1, Alerts: 1, Opened: 1}, 1)
}

func TestAFileOfAHelperGoesToP5AndNotToP3(t *testing.T) {
	s := newSensor(Options{})
	got := s.one(t, helperCodeEv(kidKey))
	if got.Rule != UnexpectedHelper || got.Severity != SeverityCritical || !slices.Equal(got.Rules, []Rule{UnexpectedHelper}) {
		t.Errorf("alert = %+v, want P5 alone", got)
	}
}

func TestAnAlertSaysThatTheKernelStartedItsSubject(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, configured())
	if got := s.one(t, helperEv(kidKey, "/tmp/evil", quiet)); !got.Helper {
		t.Errorf("alert of an execution = %+v, want Helper", got)
	}
	if got := s.one(t, helperCodeEv(key(12, 1))); !got.Helper {
		t.Errorf("alert of a file of code = %+v, want Helper", got)
	}
	if got := s.one(t, execEv(key(13, 1), kworker, "/bin/sh", netAll)); got.Helper {
		t.Errorf("alert of an execution by a process = %+v, want no Helper", got)
	}
	if got := s.one(t, codeEv(key(14, 1))); got.Helper {
		t.Errorf("alert of code of a process = %+v, want no Helper", got)
	}
}

func TestAHelperSeenAtItsFileAndAtItsExecutionGivesOneAlert(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, configured())
	s.one(t, helperCodeEv(kidKey))
	s.none(t, helperEv(kidKey, "/tmp/evil", quiet))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1}, 1)
}

func TestAnUnexpectedHelperThatIsADirectShellGivesBothRulesInOneIncident(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, configured())
	alerts := s.apply(helperEv(kidKey, "/bin/sh", netAll))
	if len(alerts) != 2 {
		t.Fatalf("alerts = %+v, want two", alerts)
	}
	got := alerts[1]
	if alerts[0].Rule != DirectShell || got.Rule != UnexpectedHelper || got.Change != Escalated ||
		got.Incident != alerts[0].Incident || !slices.Equal(got.Rules, []Rule{DirectShell, UnexpectedHelper}) {
		t.Errorf("alerts = %+v", alerts)
	}
}
