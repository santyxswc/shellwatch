/*
 * @file unearned_test.go
 * @brief Tests of P1: which changes of credentials the old ones allowed, the words it says about the others,
 *        and what the engine does with them.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// setUIDMode is the mode of a set-user-ID program only its owner can write to.
const setUIDMode = trustedMode | domain.ModeSetUID

// every is a set with every capability the kernel has.
const every = domain.CapSet(1<<41 - 1)

// setUID is a set with CAP_SETUID alone.
const setUID = domain.CapSet(1) << domain.CapSetUID

// user returns the credentials of an ordinary user of the machine, changed by
// the given functions.
func user(changes ...func(*domain.Cred)) domain.Cred {
	c := domain.Cred{
		UID: 1000, EUID: 1000, SUID: 1000, FSUID: 1000,
		GID: 1000, EGID: 1000, SGID: 1000, FSGID: 1000,
		MapsRoot: true,
	}
	for _, change := range changes {
		change(&c)
	}
	return c
}

// rootIDs makes every user id root.
func rootIDs(c *domain.Cred) { c.UID, c.EUID, c.SUID, c.FSUID = 0, 0, 0, 0 }

// heldRootIDs makes root the effective, saved and filesystem ids, as the
// execution of a set-user-ID program of root does.
func heldRootIDs(c *domain.Cred) { c.EUID, c.SUID, c.FSUID = 0, 0, 0 }

// caps gives the process the capabilities, permitted and effective.
func caps(set domain.CapSet) func(*domain.Cred) {
	return func(c *domain.Cred) { c.Permitted, c.Effective = set, set }
}

// level puts the credentials in a user namespace that deep.
func level(n uint32) func(*domain.Cred) {
	return func(c *domain.Cred) { c.UserNSLevel = n }
}

// execution is how the credentials change: whether a program is being executed,
// what the kernel noted about its file, and the file the image of the process is.
type execution struct {
	inExec, unknown bool
	program         domain.Program
	imageMode       uint32
	imageOwner      uint32
}

// ran returns the execution of a program whose file has the given mode and
// owner, run as the given user, the image being that same file.
func ran(mode, owner, runsAs uint32) execution {
	return execution{
		inExec:    true,
		program:   domain.Program{File: toolFile, Mode: mode, Owner: owner, RunsAs: runsAs},
		imageMode: mode, imageOwner: owner,
	}
}

// Executions, and no execution at all.
var (
	noExec       = execution{imageMode: trustedMode}
	plainExec    = ran(trustedMode, 0, 1000)
	suidExec     = ran(setUIDMode, 0, 0)
	unnotedExec  = execution{inExec: true, unknown: true, imageMode: trustedMode}
	imageHasBit  = execution{imageMode: setUIDMode, imageOwner: 0, inExec: true, program: plainExec.program}
	bitNotInExec = execution{program: suidExec.program, imageMode: setUIDMode}
)

// changeOf returns a change of the credentials of a process.
func changeOf(before, after domain.Cred, x execution) *domain.Creds {
	return &domain.Creds{
		Process: domain.Process{Key: kidKey, Parent: shKey, ExeMode: x.imageMode, ExeOwner: x.imageOwner},
		Old:     before, New: after, InExec: x.inExec, Program: x.program, ProgramUnknown: x.unknown,
	}
}

func TestWhatTheOldCredentialsAllowIsNotAFinding(t *testing.T) {
	tests := []struct {
		name     string
		old, new domain.Cred
		program  execution
	}{
		{name: "CAP_SETUID where root has an id", old: user(caps(setUID)), new: user(rootIDs, caps(setUID))},
		{name: "root was the real id", old: user(func(c *domain.Cred) { c.UID = 0 }), new: user(rootIDs)},
		{name: "root was the effective id", old: user(func(c *domain.Cred) { c.EUID = 0 }), new: user(rootIDs)},
		{name: "root was the saved id", old: user(func(c *domain.Cred) { c.SUID = 0 }), new: user(rootIDs)},
		{name: "set-user-ID program of root", old: user(), new: user(heldRootIDs, caps(every)), program: suidExec},
		{
			name: "a file of another user that the mount runs as root", old: user(), new: user(heldRootIDs),
			program: ran(setUIDMode, 1001, 0),
		},
		{name: "an execution of a program nothing was noted about", old: user(), new: user(heldRootIDs), program: unnotedExec},
		{name: "capabilities of an execution", old: user(), new: user(caps(every)), program: plainExec},
		{name: "every capability in a namespace of its own", old: user(), new: user(level(1), caps(every))},
		{name: "a deeper namespace", old: user(level(1)), new: user(level(2), caps(every))},
		{name: "a capability it was permitted", old: user(func(c *domain.Cred) { c.Permitted = setUID }), new: user(caps(setUID))},
		{name: "nothing gained", old: user(), new: user()},
		{name: "something given up", old: user(rootIDs, caps(every)), new: user()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if f, ok := unearned(changeOf(tt.old, tt.new, tt.program)); ok {
				t.Errorf("finding = %+v, want none", f)
			}
		})
	}
}

// Words the reasons are made of.
const (
	became      = " became 0, the root of the machine"
	noSetUID    = "it did not hold CAP_SETUID"
	noRootThere = "it held CAP_SETUID only in a user namespace where that root has no id"
	notAllowed  = "nothing it had allowed that: none of its user ids was 0, "
	notExec     = ", and it was not executing a set-user-ID program of root"
	grew        = "capabilities grow only when a program is executed, and none was"
	goesDown    = "a process may only enter a user namespace below its own"
)

// idReasons are the two reasons about user ids that became root.
func idReasons(which, why string) []string {
	return []string{which + became, notAllowed + why + notExec}
}

func TestAPrivilegeNothingAllowedIsACriticalFinding(t *testing.T) {
	const allIDs = "the real, effective, saved and filesystem user ids"
	const heldIDs = "the effective, saved and filesystem user ids"
	noMap := func(c *domain.Cred) { c.MapsRoot = false }
	left := func(from, to string) []string {
		return []string{"it left its user namespace, " + from + " deep, for one that is " + to + " deep", goesDown}
	}
	tests := []struct {
		name     string
		old, new domain.Cred
		program  execution
		reasons  []string
	}{
		{name: "ids of root", old: user(), new: user(rootIDs), reasons: idReasons(allIDs, noSetUID)},
		{
			name: "CAP_SETUID where root has no id", old: user(noMap, level(1), caps(setUID)),
			new: user(rootIDs, noMap, level(1), caps(setUID)), reasons: idReasons(allIDs, noRootThere),
		},
		{
			name: "CAP_SETUID permitted but not effective", old: user(func(c *domain.Cred) { c.Permitted = setUID }),
			new: user(rootIDs, caps(setUID)), reasons: idReasons(allIDs, noSetUID),
		},
		{
			name: "only the filesystem id was root", old: user(func(c *domain.Cred) { c.FSUID = 0 }),
			new: user(rootIDs), reasons: idReasons("the real, effective and saved user ids", noSetUID),
		},
		{
			name: "one id", old: user(), new: user(func(c *domain.Cred) { c.EUID = 0 }),
			reasons: idReasons("the effective user id", noSetUID),
		},
		{
			name: "two ids", old: user(), new: user(func(c *domain.Cred) { c.EUID, c.SUID = 0, 0 }),
			reasons: idReasons("the effective and saved user ids", noSetUID),
		},
		{
			name: "a program without the bit", old: user(), new: user(heldRootIDs),
			program: plainExec, reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a set-user-ID program of another user", old: user(), new: user(heldRootIDs),
			program: ran(setUIDMode, 1001, 1001), reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a set-user-ID program of root on a mount that runs it as the caller", old: user(), new: user(heldRootIDs),
			program: ran(setUIDMode, 0, 1000), reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a program without the bit that runs as root", old: user(), new: user(heldRootIDs),
			program: ran(trustedMode, 0, 0), reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "only the image has the bit and belongs to root", old: user(), new: user(heldRootIDs),
			program: imageHasBit, reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a program nothing was noted about, and the real id changes too", old: user(), new: user(rootIDs),
			program: unnotedExec, reasons: idReasons(allIDs, noSetUID),
		},
		{
			name: "nothing noted and no execution", old: user(), new: user(heldRootIDs),
			program: execution{unknown: true, imageMode: trustedMode}, reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a set-user-ID program that also changes the real id", old: user(), new: user(rootIDs),
			program: suidExec, reasons: idReasons(allIDs, noSetUID),
		},
		{
			name: "a set-user-ID program outside its execution", old: user(), new: user(heldRootIDs),
			program: bitNotInExec, reasons: idReasons(heldIDs, noSetUID),
		},
		{
			name: "a capability", old: user(), new: user(caps(setUID)),
			reasons: []string{"it holds capabilities it was not permitted: cap_setuid", grew},
		},
		{
			name: "a capability that is only effective", old: user(),
			new:     user(func(c *domain.Cred) { c.Effective = 1 << domain.CapSetGID }),
			reasons: []string{"it holds capabilities it was not permitted: cap_setgid", grew},
		},
		{
			name: "six capabilities are named", old: user(), new: user(caps(0x3f)),
			reasons: []string{
				"it holds capabilities it was not permitted: " +
					"cap_chown, cap_dac_override, cap_dac_read_search, cap_fowner, cap_fsetid, cap_kill",
				grew,
			},
		},
		{
			name: "seven are counted", old: user(), new: user(caps(0x7f)),
			reasons: []string{"it holds capabilities it was not permitted: 7 of them", grew},
		},
		{
			name: "only those that are new are counted", old: user(caps(0x3f)), new: user(caps(0x7f)),
			reasons: []string{"it holds capabilities it was not permitted: cap_setgid", grew},
		},
		{
			name: "ids and capabilities", old: user(), new: user(rootIDs, caps(every)),
			reasons: append(idReasons(allIDs, noSetUID), "it holds capabilities it was not permitted: 41 of them", grew),
		},
		{name: "out of a namespace", old: user(level(1), caps(every)), new: user(caps(every)), reasons: left("1", "0")},
		{
			name: "out of a namespace during an execution", old: user(level(1)), new: user(),
			program: plainExec, reasons: left("1", "0"),
		},
		{name: "up one level of two", old: user(level(2)), new: user(level(1)), reasons: left("2", "1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := unearned(changeOf(tt.old, tt.new, tt.program))
			if !ok {
				t.Fatal("no finding")
			}
			want := finding{rule: UnearnedPrivilege, severity: SeverityCritical, reasons: tt.reasons}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v\nwant      %+v", got, want)
			}
		})
	}
}

func TestTheRuleOfUnearnedPrivilegeIsDescribed(t *testing.T) {
	info := UnearnedPrivilege.Info()
	if info.Name != "unearned-privilege" || info.Summary == "" || !slices.Equal(info.Techniques, []string{"T1068"}) {
		t.Errorf("Info() = %+v", info)
	}
}

// rootedEv returns the event of a process that became root with nothing that
// allowed it, running the given file in the control group of the prelude.
func rootedEv(k domain.ProcKey, file domain.FileID, x execution) domain.Event {
	c := changeOf(user(), user(rootIDs), x)
	c.Process = domain.Process{
		Key: k, Parent: shKey, UID: 1000, EUID: 1000, Comm: "exploit",
		Exe: file, ExeMode: x.imageMode, ExeOwner: x.imageOwner, CgroupID: 7,
	}
	return domain.Event{Kind: domain.KindCreds, Creds: c}
}

// seenRunning returns the execution that told the engine what a process runs,
// with nothing on its descriptors.
func seenRunning(k domain.ProcKey) domain.Event {
	ev := running(imageEv(k, shKey, "/usr/bin/exploit", "exploit", [3]domain.Descriptor{}), toolFile)
	ev.Exec.Args = []string{"exploit", "-x"}
	return ev
}

func TestAProcessThatBecameRootRaisesOneAlert(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)

	ev := stamped(rootedEv(kidKey, toolFile, noExec))
	got := s.one(t, ev)
	if got.Rule != UnearnedPrivilege || got.Severity != SeverityCritical || got.Change != Opened ||
		got.Trigger != domain.KindCreds || got.Incident != 1 || got.Root != kidKey || got.BootNs != 5000 {
		t.Errorf("alert = %+v", got)
	}
	if got.Creds != ev.Creds || !reflect.DeepEqual(got.Process, ev.Creds.Process) {
		t.Errorf("Creds = %+v, Process = %+v, want those of the event", got.Creds, got.Process)
	}
	if got.Filename != "/usr/bin/exploit" || got.ExeName != "exploit" || !slices.Equal(got.Args, []string{"exploit", "-x"}) {
		t.Errorf("Filename %q, ExeName %q, Args %q, want those of the process", got.Filename, got.ExeName, got.Args)
	}
	want := lineageBelowShell(Ancestor{Key: kidKey, Comm: "exploit", ExePath: "/usr/bin/exploit"})
	if !reflect.DeepEqual(got.Lineage, want) || got.Cgroup != groupPath {
		t.Errorf("Lineage = %+v, Cgroup = %q", got.Lineage, got.Cgroup)
	}

	// The same process again is the same story.
	s.none(t, rootedEv(kidKey, toolFile, noExec))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1, Asked: 1}, 1)
}

func TestAChangeAllowedByTheOldCredentialsRaisesNothing(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, domain.Event{Kind: domain.KindCreds, Creds: changeOf(user(), user(heldRootIDs), suidExec)})
	s.check(t, Stats{}, 0)
}

func TestAnAlertDuringAnExecutionDoesNotNameTheProgramBefore(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	got := s.one(t, rootedEv(kidKey, otherFile, plainExec))
	if got.Filename != "" || got.Args != nil || got.ExeName != "" {
		t.Errorf("Filename %q, Args %q, ExeName %q, want none", got.Filename, got.Args, got.ExeName)
	}
}

func TestAnAlertDuringAnExecutionDoesNotShowThePathOfTheProgramBefore(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	got := s.one(t, rootedEv(kidKey, otherFile, plainExec))
	if got.ExePath != "" {
		t.Errorf("ExePath = %q with Process.Exe %v, want none", got.ExePath, got.Process.Exe)
	}
	// The process is the first of its lineage, and its ancestors keep theirs.
	want := lineageBelowShell(Ancestor{Key: kidKey, Comm: "exploit"})
	if !reflect.DeepEqual(got.Lineage, want) || got.Cgroup != groupPath {
		t.Errorf("Lineage = %+v, Cgroup = %q, want %+v", got.Lineage, got.Cgroup, want)
	}
}

func TestAProcessNeverSeenIsStillReportedWhenItBecomesRoot(t *testing.T) {
	s := newSensor(Options{})
	got := s.one(t, rootedEv(kidKey, toolFile, noExec))
	if got.Lineage != nil || got.Filename != "" || got.Creds == nil {
		t.Errorf("alert = %+v", got)
	}
}

func TestUnearnedPrivilegeInAnIncidentEscalatesIt(t *testing.T) {
	s := newSensor(Options{})
	first := s.one(t, execEv(kidKey, shKey, "/usr/bin/nc", netOut))
	if first.Rule != DirectShell || first.Creds != nil {
		t.Fatalf("first alert = %+v", first)
	}
	got := s.one(t, rootedEv(kidKey, toolFile, noExec))
	if got.Incident != 1 || got.Change != Escalated || got.Severity != SeverityCritical || got.Signals != 2 ||
		!slices.Equal(got.Rules, []Rule{DirectShell, UnearnedPrivilege}) {
		t.Errorf("alert = %+v, want incident 1 escalated", got)
	}
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 1}, 1)
}

func TestOnlyAnExceptionOfItsOwnRuleSilencesUnearnedPrivilege(t *testing.T) {
	tests := []struct {
		rule   Rule
		alerts int
		want   Stats
	}{
		{rule: DirectShell, alerts: 1, want: Stats{Signals: 1, Alerts: 1, Opened: 1, Asked: 1}},
		{rule: UnearnedPrivilege, want: Stats{Excepted: 1, Asked: 1}},
	}
	for _, tt := range tests {
		t.Run(string(tt.rule), func(t *testing.T) {
			x := exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = tt.rule, groupPath }))
			s := newSensor(Options{Exceptions: x})
			s.none(t, append(prelude(), seenRunning(kidKey))...)
			if got := s.apply(rootedEv(kidKey, toolFile, noExec)); len(got) != tt.alerts {
				t.Fatalf("alerts = %+v, want %d", got, tt.alerts)
			}
			s.check(t, tt.want, tt.alerts)
			if got := x.Hits()[0].Count; got != tt.want.Excepted {
				t.Errorf("hits = %d, want %d", got, tt.want.Excepted)
			}
		})
	}
}

func TestACredentialsEventWithoutAProcessOrAPayloadIsIgnored(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, rootedEv(domain.ProcKey{}, toolFile, noExec), domain.Event{Kind: domain.KindCreds})
	s.check(t, Stats{}, 0)
}

func TestAPidThatComesBackInACredentialsEventDropsTheOldMember(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, execEv(kidKey, shKey, "/bin/sh", netAll))
	again := key(kidKey.PID, kidKey.StartNs+1000)
	s.one(t, rootedEv(again, toolFile, noExec))
	s.check(t, Stats{Signals: 2, Alerts: 2, Opened: 2, Closed: 1}, 1)
	s.none(t, exitEv(again))
	if got := s.engine.Open(); got != 0 {
		t.Errorf("Open() = %d after every process exited, want 0", got)
	}
}

func TestTheReasonsOfUnearnedPrivilegeHoldNothingTheProcessChose(t *testing.T) {
	s := newSensor(Options{})
	ev := rootedEv(kidKey, toolFile, noExec)
	ev.Creds.Comm = "\x1b[2J"
	for _, reason := range s.one(t, ev).Reasons {
		if strings.ContainsRune(reason, 0x1b) {
			t.Errorf("reason %q holds the name of the process", reason)
		}
	}
}
