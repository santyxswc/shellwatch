/*
 * @file untrusted_test.go
 * @brief Tests of who is an outsider to a file and of P4: which programs that make their process root are a
 *        finding, how severe it is, and what the engine does with them.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestWhoIsAnOutsiderToAFileOrADirectory(t *testing.T) {
	const (
		every = "every user can write to it"
		ofA   = "it belongs to user 1000, and not to root"
		group = "every user of group 50 can write to it"
	)
	tests := []struct {
		name                        string
		owner, group, mode, trusted uint32
		want                        string
	}{
		{name: "of root", mode: 0o100755},
		{name: "of root, set-user-ID and of a group", group: 50, mode: 0o104755},
		{name: "every user can write to a file of root", mode: 0o100757, want: every},
		{name: "every user can write, before the owner is looked at", owner: 1000, mode: 0o100777, want: every},
		{name: "every user can write to a file of the trusted user", owner: 1000, mode: 0o100757, trusted: 1000, want: every},
		{name: "a sticky directory that every user can write to", mode: 0o041777, want: every},
		{name: "of another user", owner: 1000, mode: 0o100755, want: ofA},
		{name: "of another user that cannot write it", owner: 1000, mode: 0o100555, want: ofA},
		{name: "of another user and its group can write it", owner: 1000, group: 50, mode: 0o100775, want: ofA},
		{name: "of a user other than the trusted one", owner: 1000, mode: 0o100755, trusted: 1001, want: ofA},
		{name: "of the trusted user", owner: 1000, mode: 0o100755, trusted: 1000},
		{name: "of the trusted user and its group can write it", owner: 1000, group: 50, mode: 0o100775, trusted: 1000},
		{name: "of root, with another user trusted", mode: 0o100755, trusted: 1000},
		{name: "a group of a file of root can write it", group: 50, mode: 0o100775, want: group},
		{name: "a group of a file of root can write it, with a user trusted", group: 50, mode: 0o100775, trusted: 1000, want: group},
		{name: "the group of root can write it", mode: 0o100775},
		{name: "a group that can only read it", group: 50, mode: 0o100750},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := outsider("it", tt.owner, tt.group, tt.mode, tt.trusted); got != tt.want {
				t.Errorf("outsider = %q, want %q", got, tt.want)
			}
		})
	}
}

// Modes of directories.
const (
	rootDir   = 0o040755
	openDir   = 0o040777
	stickyDir = 0o041777
	groupDir  = 0o040775
)

// sound returns a set-user-ID program of root in a directory of root, changed
// by the given functions.
func sound(changes ...func(*domain.Program)) domain.Program {
	p := domain.Program{File: toolFile, Mode: setUIDMode, RunsAs: 0, DirMode: rootDir}
	for _, change := range changes {
		change(&p)
	}
	return p
}

// executed returns the change of the execution of a program.
func executed(before, after domain.Cred, p domain.Program) *domain.Creds {
	return changeOf(before, after, execution{inExec: true, program: p, imageMode: trustedMode})
}

// Words the reasons of P4 are made of.
const (
	rootedBy = "it became root by the execution of a program"
	gaveCaps = "the execution of a program gave it capabilities that lead to root: "
)

func TestWhichProgramsThatGiveRootAreUntrusted(t *testing.T) {
	// Without the set-user-ID bit: with it the kernel would have run it as
	// that user.
	ofUser := func(p *domain.Program) { p.Owner, p.Mode = 1000, p.Mode&^domain.ModeSetUID }
	// On a mount that maps ids, where user 1000 on disk is root.
	mapped := func(p *domain.Program) { p.Owner, p.Group = 1000, 1000 }
	openToAll := func(p *domain.Program) { p.Mode |= 0o002 }
	openToGroup := func(p *domain.Program) { p.Group, p.Mode = 50, p.Mode|0o020 }
	dirOfUser := func(p *domain.Program) { p.DirOwner = 1000 }
	inDir := func(mode uint32) func(*domain.Program) { return func(p *domain.Program) { p.DirMode = mode } }
	const (
		program = "that program"
		dir     = "the directory that program is in"
	)
	tests := []struct {
		name     string
		program  domain.Program
		severity Severity // zero when there is no finding
		why      string
	}{
		{name: "of root in a directory of root", program: sound()},
		{name: "of the group of root that can write it", program: sound(func(p *domain.Program) { p.Mode |= 0o020 })},
		{name: "in a directory of the group of root", program: sound(inDir(groupDir))},
		{name: "of a user", program: sound(ofUser), severity: SeverityCritical,
			why: program + " belongs to user 1000, and not to root"},
		{name: "that every user can write", program: sound(openToAll), severity: SeverityCritical,
			why: "every user can write to " + program},
		{name: "that a group can write", program: sound(openToGroup), severity: SeverityCritical,
			why: "every user of group 50 can write to " + program},
		{name: "in a directory of a user", program: sound(dirOfUser), severity: SeverityHigh,
			why: dir + " belongs to user 1000, and not to root"},
		{name: "in a directory every user can write", program: sound(inDir(openDir)), severity: SeverityHigh,
			why: "every user can write to " + dir},
		{name: "in a sticky directory every user can write", program: sound(inDir(stickyDir)), severity: SeverityHigh,
			why: "every user can write to " + dir},
		{name: "in a directory a group can write",
			program: sound(inDir(groupDir), func(p *domain.Program) { p.DirGroup = 50 })},
		{name: "of root on a mount that maps ids", program: sound(mapped)},
		{name: "of root on a mount that maps ids, in a directory of the same", program: sound(mapped, dirOfUser)},
		{name: "of root on a mount that maps ids, in a directory of another user",
			program:  sound(mapped, func(p *domain.Program) { p.DirOwner = 2000 }),
			severity: SeverityHigh, why: dir + " belongs to user 2000, and not to root"},
		{name: "of root on a mount that maps ids, that every user can write", program: sound(mapped, openToAll),
			severity: SeverityCritical, why: "every user can write to " + program},
		{name: "of a user in a directory of a user", program: sound(ofUser, dirOfUser), severity: SeverityCritical,
			why: program + " belongs to user 1000, and not to root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := untrusted(executed(user(), user(heldRootIDs), tt.program))
			if tt.severity == 0 {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: UntrustedProgram, severity: tt.severity, reasons: []string{rootedBy, tt.why}}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
			}
		})
	}
}

func TestOnlyTheCapabilitiesThatLeadToRootMakeAProgramMatter(t *testing.T) {
	leads := map[domain.Capability]string{
		0: "cap_chown", 1: "cap_dac_override", 2: "cap_dac_read_search", 3: "cap_fowner", 6: "cap_setgid",
		7: "cap_setuid", 16: "cap_sys_module", 17: "cap_sys_rawio", 19: "cap_sys_ptrace", 21: "cap_sys_admin",
		27: "cap_mknod", 31: "cap_setfcap",
	}
	ofUser := sound(func(p *domain.Program) { p.Owner, p.Mode = 1000, trustedMode })
	for n := range domain.Capability(41) {
		got, ok := untrusted(executed(user(), user(caps(1<<n)), ofUser))
		name, want := leads[n]
		if ok != want {
			t.Errorf("%s: finding = %t, want %t", n, ok, want)
			continue
		}
		if ok && (got.severity != SeverityCritical || got.reasons[0] != gaveCaps+name) {
			t.Errorf("%s: finding = %+v", n, got)
		}
	}
	// The harmless ones that came with it are not named.
	got, ok := untrusted(executed(user(), user(caps(setUID|1<<10|1<<13)), ofUser))
	if !ok || got.reasons[0] != gaveCaps+"cap_setuid" {
		t.Errorf("finding = %+v, %t, want cap_setuid alone", got, ok)
	}
}

func TestWhatP4DoesNotLookAt(t *testing.T) {
	bad := sound(func(p *domain.Program) { p.Mode |= 0o002 })
	unknown := executed(user(), user(heldRootIDs), bad)
	unknown.ProgramUnknown = true
	notExec := executed(user(), user(heldRootIDs), bad)
	notExec.InExec = false
	tests := []struct {
		name  string
		creds *domain.Creds
	}{
		{name: "a change outside an execution", creds: notExec},
		{name: "a program nothing was noted about", creds: unknown},
		{name: "nothing gained", creds: executed(user(), user(), bad)},
		{name: "another user that is not root", creds: executed(user(), user(func(c *domain.Cred) { c.EUID = 1001 }), bad)},
		{name: "root already", creds: executed(user(rootIDs), user(rootIDs), bad)},
		{name: "capabilities it already had", creds: executed(user(caps(every)), user(caps(every)), bad)},
		{name: "capabilities inside a user namespace", creds: executed(user(level(1)), user(level(1), caps(every)), bad)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := untrusted(tt.creds); ok {
				t.Errorf("finding = %+v, want none", got)
			}
		})
	}
}

func TestTheRuleOfUntrustedProgramsIsDescribed(t *testing.T) {
	info := UntrustedProgram.Info()
	if info.Name != "untrusted-program" || info.Summary == "" || !slices.Equal(info.Techniques, []string{"T1548.001", "T1068"}) {
		t.Errorf("Info() = %+v", info)
	}
}

// untrustedEv returns the event of a process of the control group of the
// prelude that a program made root.
func untrustedEv(k domain.ProcKey, p domain.Program) domain.Event {
	ev := rootedEv(k, toolFile, execution{inExec: true, program: p, imageMode: trustedMode})
	ev.Creds.New = user(heldRootIDs)
	return ev
}

func TestAnUntrustedProgramRaisesAnAlertOfItsOwn(t *testing.T) {
	s := newSensor(Options{})
	ev := untrustedEv(kidKey, sound(func(p *domain.Program) { p.DirMode = openDir }))
	got := s.one(t, ev)
	if got.Rule != UntrustedProgram || got.Severity != SeverityHigh || got.Change != Opened || got.Creds != ev.Creds ||
		!slices.Equal(got.Rules, []Rule{UntrustedProgram}) {
		t.Errorf("alert = %+v", got)
	}
}

func TestAChangeThatP1FindsIsRaisedByP4AsWellInOneIncident(t *testing.T) {
	s := newSensor(Options{})
	// The real id changes too, which no set-user-ID program does.
	ev := untrustedEv(kidKey, sound(func(p *domain.Program) { p.Mode |= 0o002 }))
	ev.Creds.New = user(rootIDs)
	alerts := s.apply(ev)
	if len(alerts) != 2 {
		t.Fatalf("alerts = %+v, want two", alerts)
	}
	got := alerts[1]
	if alerts[0].Rule != UnearnedPrivilege || got.Rule != UntrustedProgram || got.Change != Escalated ||
		got.Incident != alerts[0].Incident || !slices.Equal(got.Rules, []Rule{UnearnedPrivilege, UntrustedProgram}) {
		t.Errorf("alerts = %+v", alerts)
	}
}

func TestAnExceptionForP1DoesNotHideAnUntrustedProgram(t *testing.T) {
	x := exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = UnearnedPrivilege, groupPath }))
	s := newSensor(Options{Exceptions: x})
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	ev := untrustedEv(kidKey, sound(func(p *domain.Program) { p.Mode |= 0o002 }))
	ev.Creds.New = user(rootIDs)
	got := s.one(t, ev)
	if got.Rule != UntrustedProgram || !slices.Equal(got.Rules, []Rule{UntrustedProgram}) || x.Hits()[0].Count != 1 {
		t.Errorf("alert = %+v, hits %d, want P4 alone and one hit", got, x.Hits()[0].Count)
	}
}

func TestAMissedExecutionOfAnUntrustedProgramIsFoundByP4(t *testing.T) {
	s := newSensor(Options{})
	ev := untrustedEv(kidKey, sound(func(p *domain.Program) { p.Mode |= 0o002 }))
	ev.Creds.Found = true
	if got := s.one(t, ev); got.Rule != UntrustedProgram {
		t.Errorf("alert = %+v, want P4", got)
	}
}

func TestForeignCodeAfterAnUntrustedProgramEscalatesTheIncident(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, untrustedEv(kidKey, sound(func(p *domain.Program) { p.DirOwner = 1000 })))
	got := s.one(t, codeEv(kidKey))
	if got.Incident != 1 || got.Change != Escalated || got.Severity != SeverityCritical ||
		!slices.Equal(got.Rules, []Rule{UntrustedProgram, ForeignCode}) {
		t.Errorf("alert = %+v, want incident 1 escalated", got)
	}
}

func TestOnlyAnExceptionOfItsOwnRuleSilencesAnUntrustedProgram(t *testing.T) {
	ev := untrustedEv(kidKey, sound(func(p *domain.Program) { p.DirOwner = 1000 }))
	for rule, alerts := range map[Rule]int{UnearnedPrivilege: 1, UntrustedProgram: 0} {
		x := exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = rule, groupPath }))
		s := newSensor(Options{Exceptions: x})
		s.none(t, append(prelude(), seenRunning(kidKey))...)
		if got := s.apply(ev); len(got) != alerts || x.Hits()[0].Count != uint64(1-alerts) { //nolint:gosec // 0 or 1
			t.Errorf("an exception for %s: alerts = %+v, hits %d", rule, got, x.Hits()[0].Count)
		}
	}
}
