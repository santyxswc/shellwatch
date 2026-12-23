/*
 * @file foreign_test.go
 * @brief Tests of P3: which files a process with privileges must not run code from, the words it says about
 *        them, and what the engine does with them.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// ownedBy returns a program of the given user, as the one that gave a process
// its privileges.
func ownedBy(uid uint32) domain.Program {
	return domain.Program{File: runnerFile, Owner: uid, Mode: setUIDMode}
}

// Why a file is foreign code.
const (
	gaveIt     = "it has privileges that the execution of a program gave it, and it is about to run code from another file"
	ofItsGroup = "every user of group 50 can write to that file: somebody else decides what runs with those privileges"
	everyUser  = "every user can write to that file: somebody else decides what runs with those privileges"
	ofUser1000 = "that file belongs to user 1000, and not to root: somebody else decides what runs with those privileges"
)

// codeEv returns the event of a process of the control group of the prelude,
// running the tool, that maps a file of a user, changed by the given functions.
func codeEv(k domain.ProcKey, changes ...func(*domain.Code)) domain.Event {
	c := &domain.Code{
		Process: domain.Process{
			Key: k, Parent: shKey, UID: 1000, Comm: "exploit",
			Exe: toolFile, ExeMode: trustedMode, CgroupID: 7,
		},
		File: otherFile, Owner: 1000, Mode: 0o100755,
		Path: "/home/user/evil.so", Giver: ownedBy(0),
	}
	for _, change := range changes {
		change(c)
	}
	return domain.Event{Kind: domain.KindCode, Code: c}
}

// ofRoot makes the file of a code event one that only root controls.
func ofRoot(c *domain.Code) { c.Owner = 0 }

// duringExec marks the file of a code event as one the kernel maps.
func duringExec(c *domain.Code) { c.InExec = true }

func TestWhichFilesAreForeignCode(t *testing.T) {
	tests := []struct {
		name        string
		owner, mode uint32
		group       uint32
		giver       domain.Program
		why         string // empty when there is no finding
	}{
		{name: "of another user", owner: 1000, mode: 0o100755, giver: ownedBy(0), why: ofUser1000},
		{name: "of another user and nobody can write it", owner: 1000, mode: 0o100555, giver: ownedBy(0), why: ofUser1000},
		{name: "of root", mode: 0o100755, giver: ownedBy(0)},
		{name: "of root that the group of root can write", mode: 0o100775, giver: ownedBy(0)},
		{name: "of root that another group can write", mode: 0o100775, group: 50, giver: ownedBy(0), why: ofItsGroup},
		{name: "of root and of another group that can only read it", mode: 0o100755, group: 50, giver: ownedBy(0)},
		{name: "of the owner of the giver that its group can write", owner: 1000, mode: 0o100775, group: 1000, giver: ownedBy(1000)},
		{name: "of root that every user can write", mode: 0o100757, giver: ownedBy(0), why: everyUser},
		{name: "of another user that every user can write", owner: 1000, mode: 0o100777, giver: ownedBy(0), why: everyUser},
		{name: "of the owner of the program that gave", owner: 1000, mode: 0o100755, giver: ownedBy(1000)},
		{name: "of the owner of the giver that every user can write", owner: 1000, mode: 0o100757, giver: ownedBy(1000), why: everyUser},
		{name: "of root below a giver of a user", mode: 0o100755, giver: ownedBy(1000)},
		{name: "of a user other than the owner of the giver", owner: 1000, mode: 0o100755, giver: ownedBy(1001), why: ofUser1000},
		{name: "of a user and the giver is unknown", owner: 1000, mode: 0o100755, why: ofUser1000},
		{name: "of root and the giver is unknown", mode: 0o100755},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := foreign(&domain.Code{Owner: tt.owner, Group: tt.group, Mode: tt.mode, Giver: tt.giver})
			if tt.why == "" {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: ForeignCode, severity: SeverityCritical, reasons: []string{gaveIt, tt.why}}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
			}
		})
	}
}

func TestTheRuleOfForeignCodeIsDescribed(t *testing.T) {
	info := ForeignCode.Info()
	if info.Name != "foreign-code" || info.Summary == "" || !slices.Equal(info.Techniques, []string{"T1548.001", "T1574"}) {
		t.Errorf("Info() = %+v", info)
	}
}

func TestForeignCodeRaisesAnAlertThatCarriesTheFile(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)

	ev := stamped(codeEv(kidKey))
	got := s.one(t, ev)
	if got.Rule != ForeignCode || got.Severity != SeverityCritical || got.Change != Opened ||
		got.Trigger != domain.KindCode || got.Incident != 1 || got.Root != kidKey || got.BootNs != 5000 {
		t.Errorf("alert = %+v", got)
	}
	if got.Code != ev.Code || got.Creds != nil || !reflect.DeepEqual(got.Process, ev.Code.Process) {
		t.Errorf("Code = %+v, Creds = %+v, Process = %+v, want those of the event", got.Code, got.Creds, got.Process)
	}
	if got.Filename != "/usr/bin/exploit" || got.ExeName != "exploit" || got.ExePath != "/usr/bin/exploit" ||
		!slices.Equal(got.Args, []string{"exploit", "-x"}) {
		t.Errorf("Filename %q, ExeName %q, ExePath %q, Args %q, want those of the process",
			got.Filename, got.ExeName, got.ExePath, got.Args)
	}
	want := lineageBelowShell(Ancestor{Key: kidKey, Comm: "exploit", ExePath: "/usr/bin/exploit"})
	if !reflect.DeepEqual(got.Lineage, want) || got.Cgroup != groupPath {
		t.Errorf("Lineage = %+v, Cgroup = %q", got.Lineage, got.Cgroup)
	}
}

func TestAnAlertAboutCodeOfAnExecutionDoesNotNameTheProgramBefore(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	got := s.one(t, codeEv(kidKey, duringExec))
	if got.Filename != "" || got.Args != nil || got.ExeName != "" || got.ExePath != "" {
		t.Errorf("Filename %q, Args %q, ExeName %q, ExePath %q, want none", got.Filename, got.Args, got.ExeName, got.ExePath)
	}
	// The process is the first of its lineage, and its ancestors keep theirs.
	want := lineageBelowShell(Ancestor{Key: kidKey, Comm: "exploit"})
	if !reflect.DeepEqual(got.Lineage, want) || got.Cgroup != groupPath {
		t.Errorf("Lineage = %+v, Cgroup = %q, want %+v", got.Lineage, got.Cgroup, want)
	}
}

func TestForeignCodeOfAProcessNeverSeenIsStillReported(t *testing.T) {
	s := newSensor(Options{})
	got := s.one(t, codeEv(kidKey))
	if got.Lineage != nil || got.Filename != "" || got.Code == nil {
		t.Errorf("alert = %+v", got)
	}
}

func TestACodeEventThatSaysNothingRaisesNothing(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, codeEv(domain.ProcKey{}), codeEv(kidKey, ofRoot), domain.Event{Kind: domain.KindCode})
	s.check(t, Stats{}, 0)
}

func TestASecondForeignFileOfAnIncidentIsNotASecondAlert(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, codeEv(kidKey))
	s.none(t, codeEv(kidKey, func(c *domain.Code) { c.File, c.Path = runnerFile, "/tmp/other.so" }))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1}, 1)
}

func TestForeignCodeInAnIncidentEscalatesIt(t *testing.T) {
	s := newSensor(Options{})
	first := s.one(t, execEv(kidKey, shKey, "/usr/bin/nc", netOut))
	if first.Rule != DirectShell || first.Code != nil {
		t.Fatalf("first alert = %+v", first)
	}
	got := s.one(t, codeEv(kidKey))
	if got.Incident != 1 || got.Change != Escalated || got.Severity != SeverityCritical || got.Signals != 2 ||
		!slices.Equal(got.Rules, []Rule{DirectShell, ForeignCode}) {
		t.Errorf("alert = %+v, want incident 1 escalated", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1}, 1)
}

func TestAPidThatComesBackInACodeEventDropsTheOldMember(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(kidKey, shKey, "/bin/sh", netAll))
	again := key(kidKey.PID, kidKey.StartNs+1000)
	s.one(t, codeEv(again))
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 2, Closed: 1}, 1)
	s.none(t, exitEv(again))
	if got := s.engine.Open(); got != 0 {
		t.Errorf("Open() = %d after every process exited, want 0", got)
	}
}

func TestOnlyAnExceptionOfItsOwnRuleSilencesForeignCode(t *testing.T) {
	tests := []struct {
		rule   Rule
		alerts int
		want   Stats
	}{
		{rule: UnearnedPrivilege, alerts: 1, want: Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 1}},
		{rule: ForeignCode, want: Stats{Excepted: 1, Asked: 1}},
	}
	for _, tt := range tests {
		t.Run(string(tt.rule), func(t *testing.T) {
			x := exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = tt.rule, groupPath }))
			s := newSensor(Options{Exceptions: x})
			s.none(t, append(prelude(), seenRunning(kidKey))...)
			if got := s.apply(codeEv(kidKey)); len(got) != tt.alerts {
				t.Fatalf("alerts = %+v, want %d", got, tt.alerts)
			}
			s.check(t, tt.want, tt.alerts)
			if got := x.Hits()[0].Count; got != tt.want.Excepted {
				t.Errorf("hits = %d, want %d", got, tt.want.Excepted)
			}
		})
	}
}

func TestAnAlertAboutAFileBeingExecutedNamesTheProgramThatAsked(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	got := s.one(t, codeEv(kidKey, func(c *domain.Code) { c.Executed = true }))
	// The process has not changed yet: what is known about it is still true.
	if got.Filename != "/usr/bin/exploit" || got.ExeName != "exploit" || got.ExePath != "/usr/bin/exploit" ||
		!slices.Equal(got.Args, []string{"exploit", "-x"}) || got.Lineage[0].ExePath != "/usr/bin/exploit" {
		t.Errorf("Filename %q, ExeName %q, ExePath %q, Args %q, want those of the process",
			got.Filename, got.ExeName, got.ExePath, got.Args)
	}
}
