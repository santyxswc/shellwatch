/*
 * @file account_test.go
 * @brief Tests of A1: which changes to the files of the accounts are a finding and how severe, and what the engine
 *        does with them: the lock of the accounts, a process of an incident, a container and an exception.
 * @author Santiago Caicedo
 */

package detect

import (
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// editorFile is the program that changes the files in these tests.
var editorFile = domain.FileID{Dev: 8, Ino: 910}

// fileChange returns a change to a file of /etc by a program of root with
// nothing but ordinary descriptors.
func fileChange(name string, how domain.AccountHow) *domain.AccountChange {
	return &domain.AccountChange{
		Process: domain.Process{Key: otherKey, Parent: initKey, Comm: "tool", Exe: editorFile, ExeMode: trustedMode, Stdio: quiet},
		Dir:     domain.DirEtc, Name: name, How: how,
		File: domain.FileID{Dev: 8, Ino: 300}, Mode: 0o100644, Links: 1,
	}
}

// replaced returns a change that gave the name to a new file that was next
// to it, as the tools do.
func replaced(name string) *domain.AccountChange {
	c := fileChange(name, domain.AccountRenamed)
	c.Other, c.OtherHere = name+"+", true
	return c
}

// inSudoers returns a change to a file of /etc/sudoers.d.
func inSudoers(name string, how domain.AccountHow) *domain.AccountChange {
	c := fileChange(name, how)
	c.Dir = domain.DirSudoers
	return c
}

func TestWhichChangesToTheAccountsAreAFinding(t *testing.T) {
	appended := func(name string) *domain.AccountChange {
		c := fileChange(name, domain.AccountOpened)
		c.WriteOnly = true
		return c
	}
	with := func(c *domain.AccountChange, change func(*domain.AccountChange)) *domain.AccountChange {
		change(c)
		return c
	}
	tests := []struct {
		name     string
		change   *domain.AccountChange
		ctx      accountContext
		severity Severity // zero when there is no finding
		says     string   // what one of the reasons has to say
	}{
		{name: "a new passwd under the lock", change: replaced("passwd"), ctx: accountContext{locked: true}},
		{name: "a new shadow under the lock", change: replaced("shadow"), ctx: accountContext{locked: true}},
		{name: "a new group with no lock", change: replaced("group"), severity: SeverityMedium, says: "did not take the lock"},
		{
			name: "a new gshadow that came from another directory, under the lock", ctx: accountContext{locked: true},
			change: with(replaced("gshadow"), func(c *domain.AccountChange) { c.OtherHere = false }),
		},
		{name: "passwd opened only to write", change: appended("passwd"), ctx: accountContext{locked: true}, severity: SeverityMedium, says: "only to write"},
		{name: "shadow written where it is", change: fileChange("shadow", domain.AccountWritten), ctx: accountContext{locked: true}, severity: SeverityMedium, says: "wrote into the file"},
		{
			name:     "group written through memory",
			change:   with(fileChange("group", domain.AccountWritten), func(c *domain.AccountChange) { c.Mapped = true }),
			severity: SeverityMedium, says: "mapped the file",
		},
		{name: "gshadow cut", change: fileChange("gshadow", domain.AccountCut), severity: SeverityMedium, says: "cut the file"},
		{
			name:   "passwd becomes a link",
			change: with(fileChange("passwd", domain.AccountSymlinked), func(c *domain.AccountChange) { c.Other = "/tmp/p" }),
			ctx:    accountContext{locked: true}, severity: SeverityMedium, says: "leads to /tmp/p",
		},
		{
			name:     "shadow is given a name somewhere else",
			change:   with(fileChange("shadow", domain.AccountLinkedOut), func(c *domain.AccountChange) { c.Other = "s" }),
			severity: SeverityMedium, says: "one more name, s, in another directory",
		},
		{
			name: "shadow is given another name next to it",
			change: with(fileChange("shadow.bak", domain.AccountLinked), func(c *domain.AccountChange) {
				c.Other, c.OtherHere = "shadow", true
			}),
			severity: SeverityMedium, says: "it changed /etc/shadow,",
		},
		{
			name: "passwd is given another name next to it under the lock, as vipw keeps a copy", ctx: accountContext{locked: true},
			change: with(fileChange("passwd-", domain.AccountLinked), func(c *domain.AccountChange) {
				c.Other, c.OtherHere = "passwd", true
			}),
		},
		{
			name: "sudoers is given another name next to it, under the lock of the accounts", ctx: accountContext{locked: true},
			change: with(fileChange("sudoers.bak", domain.AccountLinked), func(c *domain.AccountChange) {
				c.Other, c.OtherHere = "sudoers", true
			}),
			severity: SeverityMedium, says: "one more name, sudoers.bak",
		},
		{
			name: "a file that the sensor saw get a name of its own is written under it", ctx: accountContext{alias: "/etc/shadow", aliasRole: domain.Accounts},
			change:   with(fileChange("s", domain.AccountWritten), func(*domain.AccountChange) {}),
			severity: SeverityMedium, says: "under another name that it has, /etc/s",
		},
		{
			name: "that file is given to another name, which changes nothing in it", ctx: accountContext{alias: "/etc/shadow", aliasRole: domain.Accounts},
			change: replaced("s"),
		},
		{
			name: "the lock that the tools of shadow make next to the file",
			change: with(fileChange("passwd.lock", domain.AccountLinked), func(c *domain.AccountChange) {
				c.Other, c.OtherHere = "passwd.4242", true
			}),
		},
		{
			name: "a file that exists is given the name passwd",
			change: with(fileChange("passwd", domain.AccountLinked), func(c *domain.AccountChange) {
				c.Other, c.OtherHere = "passwd.new", true
			}),
			severity: SeverityMedium, says: "did not take the lock",
		},
		{name: "a new sudoers", change: replaced("sudoers"), severity: SeverityLow, says: "as visudo and the packages leave one"},
		{name: "a new sudoers under the lock of the accounts", change: replaced("sudoers"), ctx: accountContext{locked: true}, severity: SeverityLow},
		{name: "sudoers written where it is", change: appended("sudoers"), severity: SeverityMedium},
		{name: "a new doas.conf", change: replaced("doas.conf"), severity: SeverityLow},
		{
			name:     "a file made in sudoers.d",
			change:   with(inSudoers("lab", domain.AccountOpened), func(c *domain.AccountChange) { c.Created = true }),
			severity: SeverityLow, says: "it changed /etc/sudoers.d/lab, one of the files that say who may become root",
		},
		{
			name:     "a file made in sudoers.d only to write",
			change:   with(inSudoers("lab", domain.AccountOpened), func(c *domain.AccountChange) { c.Created, c.WriteOnly = true, true }),
			severity: SeverityLow, says: "there was none with that name",
		},
		{
			name:     "a file made in sudoers.d to read and write, and written",
			change:   with(inSudoers("lab", domain.AccountWritten), func(c *domain.AccountChange) { c.Created = true }),
			severity: SeverityLow, says: "made the file and wrote it",
		},
		{
			name:     "a passwd that was not there is made, with no lock",
			change:   with(fileChange("passwd", domain.AccountOpened), func(c *domain.AccountChange) { c.Created, c.WriteOnly = true, true }),
			severity: SeverityMedium, says: "did not take the lock",
		},
		{name: "a file of sudoers.d that is given the name", change: inSudoers("lab", domain.AccountRenamed), severity: SeverityLow},
		{name: "a name of sudoers.d that sudo does not read", change: inSudoers("lab.dpkg-new", domain.AccountWritten)},
		{name: "a name of sudoers.d that ends as a copy of an editor", change: inSudoers("lab~", domain.AccountWritten)},
		{
			name:     "a name that sudo does not read, of a file that has another",
			change:   with(inSudoers("lab.bak", domain.AccountWritten), func(c *domain.AccountChange) { c.Links = 2 }),
			severity: SeverityMedium,
		},
		{
			name:     "a name of sudoers.d that was cut",
			change:   with(inSudoers(strings.Repeat("a", 60)+".b~", domain.AccountWritten), func(c *domain.AccountChange) { c.NameTruncated = true }),
			severity: SeverityMedium,
		},
		{name: "another file of /etc", change: appended("hostname")},
		{name: "the lock of the accounts", change: appended(".pwd.lock")},
		{name: "a file called passwd in sudoers.d", change: inSudoers("passwd", domain.AccountRenamed), severity: SeverityLow},
		{
			name:   "a new passwd under the lock, by a user that is not root",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.EUID = 1000 }),
			ctx:    accountContext{locked: true}, severity: SeverityHigh, says: "it runs as user 1000",
		},
		{
			name:   "a new passwd under the lock, by a program of a user",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.ExeOwner = 1000 }),
			ctx:    accountContext{locked: true}, severity: SeverityHigh, says: "somebody other than root can change the program",
		},
		{
			name:   "a new passwd under the lock, by a program that everybody can write",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.ExeMode = 0o100777 }),
			ctx:    accountContext{locked: true}, severity: SeverityHigh,
		},
		{
			name:   "a new passwd under the lock, by a process of which the program is not known",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.Exe, c.ExeMode = domain.FileID{}, 0 }),
			ctx:    accountContext{locked: true},
		},
		{
			name: "a new passwd under the lock, from a container", change: replaced("passwd"),
			ctx: accountContext{locked: true, contained: true}, severity: SeverityHigh, says: "inside a container",
		},
		{
			name:   "a new passwd under the lock, on a connection",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.Stdio[1] = tcpFD() }),
			ctx:    accountContext{locked: true}, severity: SeverityHigh, says: "a connection to another machine",
		},
		{
			name:   "a new passwd under the lock, by a process with a terminal",
			change: with(replaced("passwd"), func(c *domain.AccountChange) { c.Stdio[0], c.Stdio[1] = ttyFD(), ttyFD() }),
			ctx:    accountContext{locked: true},
		},
		{
			name: "a new passwd under the lock, by a process of an incident", change: replaced("passwd"),
			ctx: accountContext{locked: true, suspect: true}, severity: SeverityLow, says: "belongs to an incident",
		},
		{name: "a new sudoers by a process of an incident", change: replaced("sudoers"), ctx: accountContext{suspect: true}, severity: SeverityLow},
		{name: "a file of sudoers.d that sudo does not read, from a container", change: inSudoers("lab.tmp", domain.AccountWritten), ctx: accountContext{contained: true}},
		{name: "a way that is not known", change: fileChange("passwd", 99), ctx: accountContext{locked: true}, severity: SeverityMedium, says: "does not know"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := accountChange(tt.change, tt.ctx)
			if ok != (tt.severity != 0) {
				t.Fatalf("finding = %v (%+v), want %v", ok, f, tt.severity != 0)
			}
			if !ok {
				return
			}
			if f.rule != AccountChange || f.severity != tt.severity {
				t.Errorf("rule %s, severity %s; want A1, %s", f.rule, f.severity, tt.severity)
			}
			if !strings.HasPrefix(f.reasons[0], "it changed /etc/") {
				t.Errorf("the first reason is %q", f.reasons[0])
			}
			if !strings.Contains(strings.Join(f.reasons, "\n"), tt.says) {
				t.Errorf("reasons %q, want one that says %q", f.reasons, tt.says)
			}
		})
	}
}

// tool returns the execution of a program of root that will change the files,
// by a child of the first process, outside every container.
func tool(k domain.ProcKey) domain.Event {
	ev := running(execEv(k, initKey, "/usr/bin/tool", quiet), editorFile)
	ev.Exec.CgroupID = 0
	return ev
}

// accountEv returns a change by the process of an earlier event.
func accountEv(k domain.ProcKey, c *domain.AccountChange) domain.Event {
	c.Key = k
	return domain.Event{Kind: domain.KindAccount, BootNs: 9000, Account: c}
}

// lockEv returns what the kernel side reports when a process takes the lock
// of the accounts: it opens the file only to write.
func lockEv(k domain.ProcKey) domain.Event {
	c := fileChange(".pwd.lock", domain.AccountOpened)
	c.WriteOnly = true
	return accountEv(k, c)
}

func TestTheAlertOfA1CarriesTheChange(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), tool(otherKey))

	a := s.one(t, accountEv(otherKey, replaced("passwd")))

	if a.Rule != AccountChange || a.Severity != SeverityMedium || a.Change != Opened || a.Trigger != domain.KindAccount {
		t.Errorf("rule %s, severity %s, change %s on %s", a.Rule, a.Severity, a.Change, a.Trigger)
	}
	if a.Account == nil || a.Account.Path() != "/etc/passwd" || a.Module != nil {
		t.Errorf("change %+v and module %+v, want the change to /etc/passwd alone", a.Account, a.Module)
	}
	if a.Process.Key != otherKey || a.Filename != "/usr/bin/tool" {
		t.Errorf("process %+v of file %q, want the tool", a.Process.Key, a.Filename)
	}
	info := AccountChange.Info()
	if info.Name != "account-change" || strings.Join(info.Techniques, " ") != "T1136.001 T1098 T1548.003" {
		t.Errorf("Info() = %+v", info)
	}
}

func TestAProcessThatTookTheLockChangesTheAccountsInSilence(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), tool(otherKey))
	// The lock, the files that the tools write next to the real ones, and
	// then the names.
	s.none(t, lockEv(otherKey))
	draft := fileChange("passwd+", domain.AccountOpened)
	draft.Created, draft.WriteOnly = true, true
	s.none(t, accountEv(otherKey, draft), accountEv(otherKey, replaced("passwd")), accountEv(otherKey, replaced("shadow")))
	s.check(t, Stats{}, 0)

	// The lock is of the process that took it. Another one has none, and a
	// process that reuses the number has none either.
	s.none(t, tool(kidKey))
	if a := s.one(t, accountEv(kidKey, replaced("group"))); a.Severity != SeverityMedium {
		t.Errorf("severity %s for a process that took no lock, want medium", a.Severity)
	}
	s.none(t, exitEv(otherKey))
	again := key(otherKey.PID, otherKey.StartNs+1)
	s.none(t, tool(again))
	if a := s.one(t, accountEv(again, replaced("gshadow"))); a.Severity != SeverityMedium {
		t.Errorf("severity %s for another process with the same number, want medium", a.Severity)
	}
}

func TestTheLockOfTheToolsOfShadowCounts(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), tool(otherKey))
	lock := fileChange("shadow.lock", domain.AccountLinked)
	lock.Other, lock.OtherHere = "shadow.4242", true
	s.none(t, accountEv(otherKey, lock), accountEv(otherKey, replaced("shadow")))
	s.check(t, Stats{}, 0)
}

// alsoNamed returns the change that gives a file of /etc one more name next
// to it.
func alsoNamed(name, other string) *domain.AccountChange {
	c := fileChange(other, domain.AccountLinked)
	c.Other, c.OtherHere = name, true
	return c
}

// writtenAs returns a write into a file under a name, where it is.
func writtenAs(name string, file domain.FileID) *domain.AccountChange {
	c := fileChange(name, domain.AccountOpened)
	c.WriteOnly, c.File, c.Links = true, file, 2
	return c
}

func TestAWriteUnderAnotherNameOfAFileOfTheAccountsIsAWriteIntoIt(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), tool(otherKey), tool(kidKey))
	old := domain.FileID{Dev: 8, Ino: 300}
	// What vipw does: the file that is there gets a second name, as a copy,
	// under the lock.
	s.none(t, lockEv(otherKey), accountEv(otherKey, alsoNamed("passwd", "passwd-")))

	// Another process writes under that name, while it is still the file.
	a := s.one(t, accountEv(kidKey, writtenAs("passwd-", old)))
	if a.Severity != SeverityMedium || !strings.Contains(a.Reasons[0], "it changed /etc/passwd,") ||
		!strings.Contains(a.Reasons[1], "under another name that it has, /etc/passwd-") {
		t.Errorf("severity %s, reasons %q", a.Severity, a.Reasons)
	}

	// vipw then gives the name to the new file. The old one is a copy from
	// then on, and what is written into it changes no account.
	fresh := replaced("passwd")
	fresh.File = domain.FileID{Dev: 8, Ino: 301}
	s.none(t, accountEv(otherKey, fresh), accountEv(grdKey, writtenAs("passwd-", old)))
}

func TestANameThatLooksLikeALockIsNotOneWhenItIsOfAFileOfTheAccounts(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), tool(otherKey))

	a := s.one(t, accountEv(otherKey, alsoNamed("shadow", "shadow.lock")))
	if a.Severity != SeverityMedium || !strings.Contains(a.Reasons[1], "one more name, shadow.lock") {
		t.Errorf("severity %s, reasons %q", a.Severity, a.Reasons)
	}
	// It took no lock by doing that: a new file with no lock is still told,
	// in the same incident and with nothing new to say, so it is counted.
	s.none(t, accountEv(otherKey, replaced("group")))
	s.check(t, Stats{Signals: 2, Alerts: 1, Opened: 1}, 1)
	// And a write under the name that looks like a lock is a write into the file.
	s.none(t, tool(kidKey))
	if a := s.one(t, accountEv(kidKey, writtenAs("shadow.lock", domain.FileID{Dev: 8, Ino: 300}))); !strings.Contains(a.Reasons[0], "it changed /etc/shadow,") {
		t.Errorf("reasons %q", a.Reasons)
	}
}

func TestAChangeUnderTheLockByAProcessOfAnIncidentJoinsIt(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	// A shell on a connection, and below it a tool of root that does
	// everything as it should.
	first := s.one(t, execEv(kidKey, shKey, "/bin/sh", netAll))
	s.none(t, running(execEv(otherKey, kidKey, "/usr/bin/tool", quiet), editorFile))
	s.none(t, lockEv(otherKey))

	a := s.one(t, accountEv(otherKey, replaced("passwd")))

	if a.Incident != first.Incident || a.Change != Escalated || a.Rule != AccountChange {
		t.Errorf("incident %d, %s by %s; want incident %d, escalated by A1", a.Incident, a.Change, a.Rule, first.Incident)
	}
	if a.Severity != first.Severity {
		t.Errorf("severity %s, want that of the incident, %s", a.Severity, first.Severity)
	}
	if len(a.Rules) != 2 {
		t.Errorf("rules of the incident = %v, want two", a.Rules)
	}
}

func TestAChangeFromAContainerIsHigh(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, prelude()...)
	// A child of the shell of the prelude, which is in a container.
	s.none(t, running(execEv(kidKey, shKey, "/usr/bin/tool", quiet), editorFile))
	s.none(t, lockEv(kidKey))

	a := s.one(t, accountEv(kidKey, replaced("passwd")))

	if a.Severity != SeverityHigh || a.Container != containerID {
		t.Errorf("severity %s in container %q, want high in %q", a.Severity, a.Container, containerID)
	}
}

func TestAnExceptionForTheAccountsNamesTheProgramThatChangesThem(t *testing.T) {
	tests := []struct {
		name     string
		rule     Rule
		change   func(c *domain.AccountChange)
		excepted bool
	}{
		{name: "the tool, and its rule", rule: AccountChange, change: func(*domain.AccountChange) {}, excepted: true},
		{name: "the tool, and the rule of modules", rule: ForeignModule, change: func(*domain.AccountChange) {}},
		{name: "another program", rule: AccountChange, change: func(c *domain.AccountChange) { c.Exe = otherFile }},
		{name: "the tool, changed so that its group can write it", rule: AccountChange, change: func(c *domain.AccountChange) { c.ExeMode = 0o100775 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := exceptionSet(t, Exception{
				ID: "tool", Rule: tt.rule, Reason: "the machine is known to change its accounts with this",
				Executable:   Image{File: editorFile, Path: "/usr/bin/tool"},
				DescendsFrom: &Image{File: runnerFile, Path: "/sbin/init"},
			})
			s := newSensor(Options{Exceptions: x})
			first := running(snapEv(initKey, domain.ProcKey{}, "/sbin/init", quiet), runnerFile)
			first.Snapshot.CgroupID = 0
			c := fileChange("sudoers", domain.AccountWritten)
			tt.change(c)
			started := tool(otherKey)
			started.Exec.Exe, started.Exec.ExeMode = c.Exe, c.ExeMode
			s.none(t, first, started)
			got := s.apply(accountEv(otherKey, c))
			if excepted := len(got) == 0; excepted != tt.excepted {
				t.Errorf("alerts = %+v, excepted %v, want %v", got, excepted, tt.excepted)
			}
			if hits := x.Hits(); (hits[0].Count == 1) != tt.excepted {
				t.Errorf("hits = %+v", hits)
			}
		})
	}
}

func TestTheSameChangeAgainIsCountedAndNotTold(t *testing.T) {
	s := routineSensor(t)
	told := 0
	for n := range 6 {
		// A job that runs the tool, in a control group that is known: what
		// a machine that manages its own sudoers does every so often.
		parent, k := key(uint32(4100+2*n), uint64(4100+2*n)), key(uint32(4101+2*n), uint64(4101+2*n)) //nolint:gosec // small test numbers
		job := execEv(parent, initKey, "/bin/sh", quiet)
		job.Exec.Args, job.Exec.Exe, job.Exec.CgroupID = []string{"sh", "-c", "apply"}, domain.FileID{Dev: 1, Ino: 20}, 7
		started := running(execEv(k, parent, "/usr/bin/tool", quiet), editorFile)
		started.Exec.CgroupID = 7
		s.none(t, job, started)
		c := replaced("sudoers")
		c.Parent = parent
		ev := accountEv(k, c)
		ev.BootNs = uint64(10 * (n + 1)) //nolint:gosec // small test numbers
		told += len(s.apply(ev))
		s.none(t, exitEv(k), exitEv(parent))
	}
	if told != 3 {
		t.Errorf("%d alerts for six changes that are alike, want the first three", told)
	}
}

func TestARecordingFromBeforeTheAccountsStillPlays(t *testing.T) {
	s := newSensor(Options{})
	// An event of the kind with nothing in it is what a mangled recording gives.
	s.none(t, domain.Event{Kind: domain.KindAccount})
	s.none(t, domain.Event{Kind: domain.KindAccount, Account: &domain.AccountChange{Name: "passwd", Dir: domain.DirEtc}})
	s.check(t, Stats{}, 0)
}
