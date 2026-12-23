/*
 * @file tampered_test.go
 * @brief Tests of P2: which credentials that nobody installed are a finding, how severe it is, the words it
 *        says about them, and what the engine does with them.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// foundOf returns credentials that were found changed, in the same object as
// before or in another one.
func foundOf(before, after domain.Cred, x execution, inPlace bool) *domain.Creds {
	c := changeOf(before, after, x)
	c.Found, c.InPlace = true, inPlace
	return c
}

// foundEv returns the event of a process of the control group of the prelude
// whose credentials were found to be others.
func foundEv(k domain.ProcKey, after domain.Cred, inPlace bool) domain.Event {
	ev := rootedEv(k, toolFile, noExec)
	ev.Creds.New, ev.Creds.Found, ev.Creds.InPlace = after, true, inPlace
	return ev
}

// writtenOver are the reasons about credentials written over in place.
func writtenOver(parts string) []string {
	return []string{
		"its credentials were written over in kernel memory; not the same: " + parts,
		"the kernel never changes credentials that are in use, it installs new ones",
	}
}

// replacedCreds are the reasons about credentials that are another object: that
// they are, and then why no installation could have led to them.
func replacedCreds(parts string, why ...string) []string {
	return append([]string{"it has other credentials than the last ones the kernel installed on it; not the same: " + parts}, why...)
}

// capReasons are the two reasons about capabilities gained with no execution.
func capReasons(which string) []string {
	return []string{"it holds capabilities it was not permitted: " + which, grew}
}

// leftForTheInitial are the two reasons about a process that left a user
// namespace one deep for the initial one.
var leftForTheInitial = []string{"it left its user namespace, 1 deep, for one that is 0 deep", goesDown}

// The parts of a set of credentials, as the reasons name them.
const (
	uidPart    = "user ids"
	gidPart    = "group ids"
	capPart    = "capabilities"
	nsPart     = "user namespace"
	everyParts = uidPart + ", " + gidPart + ", " + capPart + ", " + nsPart
)

func TestCredentialsWrittenOverAreAFindingWhateverChanged(t *testing.T) {
	tests := []struct {
		name     string
		old, new domain.Cred
		parts    string
	}{
		{name: "ids to root", old: user(), new: user(rootIDs), parts: uidPart},
		{name: "ids to another user", old: user(), new: user(func(c *domain.Cred) { c.UID, c.EUID = 1001, 1001 }), parts: uidPart},
		{name: "the real id", old: user(), new: user(func(c *domain.Cred) { c.UID = 1 }), parts: uidPart},
		{name: "the effective id", old: user(), new: user(func(c *domain.Cred) { c.EUID = 1 }), parts: uidPart},
		{name: "the saved id", old: user(), new: user(func(c *domain.Cred) { c.SUID = 1 }), parts: uidPart},
		{name: "the filesystem id", old: user(), new: user(func(c *domain.Cred) { c.FSUID = 1 }), parts: uidPart},
		{name: "the real group", old: user(), new: user(func(c *domain.Cred) { c.GID = 0 }), parts: gidPart},
		{name: "the effective group", old: user(), new: user(func(c *domain.Cred) { c.EGID = 0 }), parts: gidPart},
		{name: "the saved group", old: user(), new: user(func(c *domain.Cred) { c.SGID = 0 }), parts: gidPart},
		{name: "the filesystem group", old: user(), new: user(func(c *domain.Cred) { c.FSGID = 0 }), parts: gidPart},
		{name: "the effective capabilities", old: user(), new: user(func(c *domain.Cred) { c.Effective = 1 }), parts: capPart},
		{name: "the permitted capabilities", old: user(), new: user(func(c *domain.Cred) { c.Permitted = 1 }), parts: capPart},
		{name: "the inheritable capabilities", old: user(), new: user(func(c *domain.Cred) { c.Inheritable = 1 }), parts: capPart},
		{name: "the bounding set", old: user(), new: user(func(c *domain.Cred) { c.Bounding = 1 }), parts: capPart},
		{name: "the ambient capabilities", old: user(), new: user(func(c *domain.Cred) { c.Ambient = 1 }), parts: capPart},
		{name: "a loss of capabilities", old: user(caps(every)), new: user(), parts: capPart},
		{name: "the user namespace", old: user(), new: user(func(c *domain.Cred) { c.UserNS = 7 }), parts: nsPart},
		{name: "the depth of the namespace", old: user(), new: user(level(1)), parts: nsPart},
		{
			name: "everything, in the order of the parts", old: user(level(1)),
			new:   user(rootIDs, caps(every), func(c *domain.Cred) { c.GID, c.UserNS = 0, 7 }),
			parts: everyParts,
		},
		{
			name: "groups and namespace alone", old: user(), new: user(level(1), func(c *domain.Cred) { c.GID = 0 }),
			parts: gidPart + ", " + nsPart,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := finding{rule: TamperedCredentials, severity: SeverityCritical, reasons: writtenOver(tt.parts)}
			for _, x := range []execution{noExec, bitNotInExec, suidExec} {
				got, ok := tampered(foundOf(tt.old, tt.new, x, true))
				if !ok || !reflect.DeepEqual(got, want) {
					t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
				}
			}
		})
	}
}

func TestNothingThatAllowsAChangeExcusesAWriteOverCredentials(t *testing.T) {
	tests := []struct {
		name string
		old  domain.Cred
		x    execution
	}{
		{name: "CAP_SETUID", old: user(caps(setUID)), x: noExec},
		{name: "a saved id of root", old: user(func(c *domain.Cred) { c.SUID = 0 }), x: noExec},
		{name: "a set-user-ID image of root", old: user(), x: bitNotInExec},
		{name: "the execution of a set-user-ID program of root", old: user(), x: suidExec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			after := tt.old
			after.EUID = 0
			got, ok := tampered(foundOf(tt.old, after, tt.x, true))
			if !ok || got.severity != SeverityCritical {
				t.Errorf("finding = %+v, %t, want a critical one", got, ok)
			}
		})
	}
}

func TestReplacedCredentialsAreJudgedAsAnInstallationWouldBe(t *testing.T) {
	const (
		all   = "the real, effective, saved and filesystem user ids"
		held  = "the effective, saved and filesystem user ids"
		both  = uidPart + ", " + capPart
		forty = "41 of them"
	)
	rootSaved := func(c *domain.Cred) { c.SUID = 0 }
	noMap := func(c *domain.Cred) { c.MapsRoot = false }
	ids := func(which string) []string { return idReasons(which, noSetUID) }
	tests := []struct {
		name     string
		old, new domain.Cred
		x        execution // the zero one stands for no execution
		parts    string
		why      []string // none when there is no finding
	}{
		{name: "the real id became root", old: user(), new: user(func(c *domain.Cred) { c.UID = 0 }),
			parts: uidPart, why: ids("the real user id")},
		{name: "the effective id became root", old: user(), new: user(func(c *domain.Cred) { c.EUID = 0 }),
			parts: uidPart, why: ids("the effective user id")},
		{name: "the saved id became root", old: user(), new: user(rootSaved), parts: uidPart, why: ids("the saved user id")},
		{name: "the filesystem id became root", old: user(), new: user(func(c *domain.Cred) { c.FSUID = 0 }),
			parts: uidPart, why: ids("the filesystem user id")},
		{name: "everything of root", old: user(), new: user(rootIDs, caps(every), func(c *domain.Cred) { c.GID = 0 }),
			parts: uidPart + ", " + gidPart + ", " + capPart, why: append(ids(all), capReasons(forty)...)},
		{name: "out of a namespace", old: user(level(1)), new: user(), parts: nsPart, why: leftForTheInitial},
		{name: "out of a namespace with capabilities", old: user(level(1)), new: user(caps(every)),
			parts: capPart + ", " + nsPart, why: leftForTheInitial},
		{name: "out of a namespace with CAP_SETUID", old: user(level(1), caps(setUID)), new: user(caps(setUID)),
			parts: nsPart, why: leftForTheInitial},
		{name: "out of a namespace during an execution", old: user(level(1)), new: user(), x: plainExec,
			parts: nsPart, why: leftForTheInitial},
		{name: "CAP_SETUID permitted and not effective", old: user(func(c *domain.Cred) { c.Permitted = setUID }),
			new: user(rootIDs), parts: both, why: ids(all)},
		{name: "CAP_SETUID where root has no id", old: user(noMap, caps(setUID)), new: user(rootIDs, noMap, caps(setUID)),
			parts: uidPart, why: idReasons(all, noRootThere)},
		{name: "only the filesystem id was root", old: user(func(c *domain.Cred) { c.FSUID = 0 }), new: user(rootIDs),
			parts: uidPart, why: ids("the real, effective and saved user ids")},

		// The image of the process excuses nothing.
		{name: "a set-user-ID image of root and no execution", old: user(), new: user(heldRootIDs), x: bitNotInExec,
			parts: uidPart, why: ids(held)},

		// What an execution prepared, whose installation was missed.
		{name: "a set-user-ID program of root", old: user(), new: user(heldRootIDs, caps(every)), x: suidExec},
		{name: "a file of another user that runs as root", old: user(), new: user(heldRootIDs), x: ran(setUIDMode, 1001, 0)},
		{name: "a set-user-ID program of root and the real id", old: user(), new: user(rootIDs, caps(every)), x: suidExec,
			parts: both, why: ids(all)},
		{name: "a set-user-ID program that runs as another user", old: user(), new: user(heldRootIDs),
			x: ran(setUIDMode, 1001, 1001), parts: uidPart, why: ids(held)},
		{name: "a set-user-ID program of root that runs as the caller", old: user(), new: user(heldRootIDs),
			x: ran(setUIDMode, 0, 1000), parts: uidPart, why: ids(held)},
		{name: "a program without the bit", old: user(), new: user(heldRootIDs), x: plainExec, parts: uidPart, why: ids(held)},
		{name: "file capabilities", old: user(), new: user(caps(every)), x: plainExec},

		// A program that could not be noted down.
		{name: "an unknown program", old: user(), new: user(heldRootIDs), x: unnotedExec},
		{name: "an unknown program and the real id", old: user(), new: user(rootIDs), x: unnotedExec,
			parts: uidPart, why: ids(all)},
		{name: "nothing noted and no execution", old: user(), new: user(heldRootIDs),
			x: execution{unknown: true, imageMode: trustedMode}, parts: uidPart, why: ids(held)},

		// Capabilities with no execution, whatever explains the ids.
		{name: "every capability", old: user(), new: user(caps(every)), parts: capPart, why: capReasons(forty)},
		{name: "one effective capability", old: user(), new: user(func(c *domain.Cred) { c.Effective = 1 }),
			parts: capPart, why: capReasons("cap_chown")},
		{name: "one permitted capability", old: user(), new: user(func(c *domain.Cred) { c.Permitted = 1 }),
			parts: capPart, why: capReasons("cap_chown")},
		{name: "capabilities and another user", old: user(), new: user(caps(setUID), func(c *domain.Cred) { c.UID = 1001 }),
			parts: both, why: capReasons("cap_setuid")},
		{name: "capabilities with CAP_SETUID", old: user(caps(setUID)), new: user(rootIDs, caps(setUID|1)),
			parts: both, why: capReasons("cap_chown")},
		{name: "capabilities with a saved id of root", old: user(rootSaved), new: user(rootIDs, caps(every)),
			parts: both, why: capReasons(forty)},

		// The old credentials explain the ids.
		{name: "CAP_SETUID where root has an id", old: user(caps(setUID)), new: user(rootIDs, caps(setUID))},
		{name: "the real id was root", old: user(func(c *domain.Cred) { c.UID = 0 }), new: user(rootIDs)},
		{name: "the effective id was root", old: user(func(c *domain.Cred) { c.EUID = 0 }), new: user(rootIDs)},
		{name: "the saved id was root", old: user(rootSaved), new: user(rootIDs)},

		{name: "another user", old: user(), new: user(func(c *domain.Cred) { c.UID, c.EUID = 1001, 1001 })},
		{name: "only groups", old: user(), new: user(func(c *domain.Cred) { c.GID, c.EGID = 0, 0 })},
		{name: "a capability it was permitted", old: user(func(c *domain.Cred) { c.Permitted = setUID }), new: user(caps(setUID))},
		{name: "only what an execution keeps or may give", old: user(),
			new: user(func(c *domain.Cred) { c.Inheritable, c.Bounding, c.Ambient = every, every, every })},
		{name: "a deeper namespace", old: user(), new: user(level(1), caps(every))},
		{name: "something given up", old: user(rootIDs, caps(every)), new: user()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := tt.x
			if x == (execution{}) {
				x = noExec
			}
			got, ok := tampered(foundOf(tt.old, tt.new, x, false))
			if tt.why == nil {
				if ok {
					t.Errorf("finding = %+v, want none", got)
				}
				return
			}
			want := finding{rule: TamperedCredentials, severity: SeverityCritical, reasons: replacedCreds(tt.parts, tt.why...)}
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("finding = %+v, %t\nwant      %+v", got, ok, want)
			}
		})
	}
}

func TestTheRuleOfTamperedCredentialsIsDescribed(t *testing.T) {
	info := TamperedCredentials.Info()
	if info.Name != "tampered-credentials" || info.Summary == "" || !slices.Equal(info.Techniques, []string{"T1068"}) {
		t.Errorf("Info() = %+v", info)
	}
}

func TestOnlyCredentialsThatWereFoundAreTampered(t *testing.T) {
	groups := func(c *domain.Cred) { c.GID = 0 }
	tests := []struct {
		name  string
		creds *domain.Creds
		rule  Rule // empty when nothing is raised
	}{
		{name: "installed, became root", creds: changeOf(user(), user(rootIDs), noExec), rule: UnearnedPrivilege},
		{name: "written over, became root", creds: foundOf(user(), user(rootIDs), noExec, true), rule: TamperedCredentials},
		{name: "replaced, became root", creds: foundOf(user(), user(rootIDs), noExec, false), rule: TamperedCredentials},
		{name: "installed, only capabilities", creds: changeOf(user(), user(caps(every)), noExec), rule: UnearnedPrivilege},
		{name: "replaced, only capabilities", creds: foundOf(user(), user(caps(every)), noExec, false), rule: TamperedCredentials},
		{name: "replaced, only groups", creds: foundOf(user(), user(groups), noExec, false)},
		{name: "written over, only groups", creds: foundOf(user(), user(groups), noExec, true), rule: TamperedCredentials},
		{name: "installed, under a set-user-ID image", creds: changeOf(user(), user(rootIDs), bitNotInExec), rule: UnearnedPrivilege},
		{name: "replaced, under a set-user-ID image", creds: foundOf(user(), user(heldRootIDs), bitNotInExec, false),
			rule: TamperedCredentials},
		{name: "replaced, by a missed set-user-ID execution", creds: foundOf(user(), user(heldRootIDs), suidExec, false)},
		{name: "installed, with CAP_SETUID", creds: changeOf(user(caps(setUID)), user(rootIDs), noExec)},
		{name: "written over, with CAP_SETUID", creds: foundOf(user(caps(setUID)), user(rootIDs), noExec, true), rule: TamperedCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			alerts := s.apply(domain.Event{Kind: domain.KindCreds, Creds: tt.creds})
			if tt.rule == "" {
				if len(alerts) != 0 {
					t.Errorf("alerts = %+v, want none", alerts)
				}
				return
			}
			if len(alerts) != 1 || alerts[0].Rule != tt.rule || !slices.Equal(alerts[0].Rules, []Rule{tt.rule}) {
				t.Errorf("alerts = %+v, want one by %s alone", alerts, tt.rule)
			}
		})
	}
}

func TestTamperedCredentialsAfterAnUnearnedPrivilegeEscalateTheIncidentOnce(t *testing.T) {
	s := newSensor(Options{})
	s.one(t, rootedEv(kidKey, toolFile, noExec))
	got := s.one(t, foundEv(kidKey, user(rootIDs), true))
	if got.Incident != 1 || got.Change != Escalated || got.Rule != TamperedCredentials || got.Signals != 2 ||
		got.Severity != SeverityCritical || !slices.Equal(got.Rules, []Rule{UnearnedPrivilege, TamperedCredentials}) {
		t.Errorf("alert = %+v, want incident 1 escalated", got)
	}
	s.none(t, foundEv(kidKey, user(rootIDs), true), rootedEv(kidKey, toolFile, noExec))
	s.check(t, Stats{Signals: 4, Alerts: 2, Opened: 1}, 1)
}

func TestAnAlertAboutAMissedExecutionNamesTheProgramThatRuns(t *testing.T) {
	s := newSensor(Options{})
	// The execution was reported long before its credentials were looked at.
	s.none(t, append(prelude(), seenRunning(kidKey))...)
	ev := rootedEv(kidKey, toolFile, suidExec)
	ev.Creds.Found = true
	got := s.one(t, ev)
	if got.Filename != "/usr/bin/exploit" || got.ExeName != "exploit" || got.ExePath != "/usr/bin/exploit" ||
		len(got.Args) != 2 || got.Lineage[0].ExePath != "/usr/bin/exploit" {
		t.Errorf("Filename %q, ExeName %q, ExePath %q, Args %q, want those of the process",
			got.Filename, got.ExeName, got.ExePath, got.Args)
	}
}

func TestAnExceptionSilencesOnlyTheRuleOfCredentialsItNames(t *testing.T) {
	found, installed := foundEv(kidKey, user(rootIDs), true), rootedEv(kidKey, toolFile, noExec)
	tests := []struct {
		name  string
		rule  Rule
		ev    domain.Event
		still Rule // the rule that alerts, empty when the exception silences it
	}{
		{name: "P1 and tampering", rule: UnearnedPrivilege, ev: found, still: TamperedCredentials},
		{name: "P2 and tampering", rule: TamperedCredentials, ev: found},
		{name: "P2 and an installation", rule: TamperedCredentials, ev: installed, still: UnearnedPrivilege},
		{name: "P1 and an installation", rule: UnearnedPrivilege, ev: installed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := exceptionSet(t, covering(func(ex *Exception) { ex.Rule, ex.Cgroup = tt.rule, groupPath }))
			s := newSensor(Options{Exceptions: x})
			s.none(t, append(prelude(), seenRunning(kidKey))...)
			alerts, hits := s.apply(tt.ev), x.Hits()[0].Count
			if tt.still == "" {
				if len(alerts) != 0 || hits != 1 || s.engine.Stats().Excepted != 1 {
					t.Errorf("alerts = %+v, hits %d, want it excepted", alerts, hits)
				}
				return
			}
			if len(alerts) != 1 || alerts[0].Rule != tt.still || hits != 0 {
				t.Errorf("alerts = %+v, hits %d, want one by %s", alerts, hits, tt.still)
			}
		})
	}
}
