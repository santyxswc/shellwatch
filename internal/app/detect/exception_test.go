/*
 * @file exception_test.go
 * @brief Tests of the exceptions: which lists are accepted, what an exception covers and what it must not.
 * @author Santiago Caicedo
 */

package detect

import (
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Files of the programs the exceptions of these tests are about.
var (
	toolFile   = domain.FileID{Dev: 8, Ino: 500}
	runnerFile = domain.FileID{Dev: 8, Ino: 600}
	otherFile  = domain.FileID{Dev: 8, Ino: 700}
)

// trustedMode is the mode of a program only its owner can write to.
const trustedMode = 0o100755

// covering returns a valid exception for the tool in the control groups below
// /jobs, changed by the given functions.
func covering(changes ...func(*Exception)) Exception {
	ex := Exception{
		ID: "tool", Rule: DirectShell, Reason: "it is meant to talk",
		Executable: Image{File: toolFile, Path: "/usr/bin/tool"},
		Cgroup:     "/jobs/*",
	}
	for _, change := range changes {
		change(&ex)
	}
	return ex
}

// exceptionSet returns the set of a list that must be valid.
func exceptionSet(tb testing.TB, list ...Exception) *Exceptions {
	tb.Helper()
	x, err := NewExceptions(list)
	if err != nil {
		tb.Fatalf("NewExceptions: %v", err)
	}
	return x
}

func TestNewExceptionsRefusesWhatCannotBeJudged(t *testing.T) {
	pattern := func(p string) []Exception {
		return []Exception{covering(func(ex *Exception) { ex.Cgroup = p })}
	}
	one := func(change func(*Exception)) []Exception { return []Exception{covering(change)} }

	tests := []struct {
		name string
		list []Exception
		want string
	}{
		{name: "no id", list: one(func(ex *Exception) { ex.ID = "" }), want: "it has no id"},
		{name: "unknown rule", list: one(func(ex *Exception) { ex.Rule = "nothing" }), want: `there is no rule "nothing"`},
		{name: "no rule", list: one(func(ex *Exception) { ex.Rule = "" }), want: "there is no rule"},
		{name: "blank reason", list: one(func(ex *Exception) { ex.Reason = " \t\n" }), want: "it gives no reason"},
		{name: "zero executable", list: one(func(ex *Exception) { ex.Executable.File = domain.FileID{} }), want: "it names no executable"},
		{name: "neither lineage nor cgroup", list: pattern(""), want: "says nothing about where the program runs"},
		{
			name: "a zero ancestor",
			list: one(func(ex *Exception) { ex.DescendsFrom = &Image{Path: "/usr/bin/runner"} }),
			want: "what the program descends from is not identified",
		},
		{name: "relative cgroup", list: pattern("jobs/a"), want: "not an absolute path"},
		{name: "root cgroup", list: pattern("/"), want: "is the root"},
		{name: "everything below the root", list: pattern("/*"), want: "is the root"},
		{name: "a star in the middle", list: pattern("/a/*/b"), want: `a "*" that is not a final "/*"`},
		{name: "a star in a name", list: pattern("/a/b*"), want: `a "*" that is not a final "/*"`},
		{name: "two stars", list: pattern("/a/*/*"), want: `a "*" that is not a final "/*"`},
		{name: "two slashes", list: pattern("//"), want: "simplest form"},
		{name: "a double slash", list: pattern("/a//b"), want: "simplest form"},
		{name: "a dot", list: pattern("/a/./b"), want: "simplest form"},
		{name: "two dots", list: pattern("/a/../b"), want: "simplest form"},
		{name: "two dots before the star", list: pattern("/a/../*"), want: "simplest form"},
		{name: "a trailing slash", list: pattern("/a/"), want: "simplest form"},
		{name: "a trailing slash before the star", list: pattern("/a//*"), want: "simplest form"},
		{name: "a duplicate id", list: []Exception{covering(), covering()}, want: `the id "tool" is used by two exceptions`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, err := NewExceptions(tt.list)
			if err == nil || x != nil {
				t.Fatalf("NewExceptions = %v, %v, want an error", x, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to say %q", err, tt.want)
			}
		})
	}
}

func TestNewExceptionsAcceptsAValidList(t *testing.T) {
	tests := []struct {
		name string
		list []Exception
	}{
		{name: "nil"},
		{name: "empty", list: []Exception{}},
		{name: "by cgroup", list: []Exception{covering(func(ex *Exception) { ex.Cgroup = "/jobs" })}},
		{name: "by lineage", list: []Exception{covering(func(ex *Exception) {
			ex.Cgroup, ex.DescendsFrom = "", &Image{File: runnerFile}
		})}},
		{name: "two for one program", list: []Exception{covering(), covering(func(ex *Exception) { ex.ID = "again" })}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := exceptionSet(t, tt.list...)
			if x.Len() != len(tt.list) || len(x.Hits()) != len(tt.list) {
				t.Errorf("Len() = %d, Hits() = %v, want %d", x.Len(), x.Hits(), len(tt.list))
			}
		})
	}
}

// subject returns a process that runs the tool, a file only root can change.
func subject() domain.Process {
	return domain.Process{Key: kidKey, Parent: shKey, Exe: toolFile, ExeMode: trustedMode}
}

// lineOf returns the lineage of the subject as the table would give it: the
// process in the given control group, a shell, and the runner.
func lineOf(p *domain.Process, cgroup string) []proctable.Entry {
	return []proctable.Entry{
		{Process: *p, Cgroup: cgroup},
		{Process: domain.Process{Key: shKey, Exe: otherFile, ExeMode: trustedMode}},
		{Process: domain.Process{Key: initKey, Exe: runnerFile, ExeMode: trustedMode}},
	}
}

func TestWhatAnExceptionCovers(t *testing.T) {
	byCgroup := func(pattern string) Exception {
		return covering(func(ex *Exception) { ex.Cgroup = pattern })
	}
	byLineage := covering(func(ex *Exception) {
		ex.Cgroup, ex.DescendsFrom = "", &Image{File: runnerFile}
	})
	byBoth := covering(func(ex *Exception) { ex.DescendsFrom = &Image{File: runnerFile} })

	// The case is the subject in /jobs/a descending from the runner, changed by
	// the functions that are set.
	type scene struct {
		p    domain.Process
		line []proctable.Entry
		rule Rule
	}
	tests := []struct {
		name    string
		ex      Exception
		cgroup  string
		change  func(*scene)
		covered bool
	}{
		{name: "by lineage", ex: byLineage, covered: true},
		{name: "by lineage in an unknown cgroup", ex: byLineage, change: func(s *scene) { s.line[0].Cgroup = "" }, covered: true},
		{name: "by an exact cgroup", ex: byCgroup("/jobs/a"), covered: true},
		{name: "by a cgroup below", ex: byCgroup("/jobs/*"), covered: true},
		{name: "by a cgroup far below", ex: byCgroup("/jobs/*"), cgroup: "/jobs/a/b/c", covered: true},
		{name: "by both", ex: byBoth, covered: true},
		{name: "the file of the layer of a container", ex: byBoth, change: func(s *scene) {
			s.p.Exe, s.p.ExeLayer = otherFile, toolFile
		}, covered: true},
		{name: "an ancestor by the file of its layer", ex: byLineage, change: func(s *scene) {
			s.line[2].Exe, s.line[2].ExeLayer = otherFile, runnerFile
		}, covered: true},

		{name: "another file in the layer", ex: byBoth, change: func(s *scene) { s.p.Exe, s.p.ExeLayer = otherFile, runnerFile }},
		{name: "the file of the layer, shown as not of root", ex: byBoth, change: func(s *scene) {
			s.p.Exe, s.p.ExeLayer, s.p.ExeOwner = otherFile, toolFile, 1000
		}},
		{name: "an ancestor with another file in its layer", ex: byLineage, change: func(s *scene) {
			s.line[2].Exe, s.line[2].ExeLayer = otherFile, toolFile
		}},
		{name: "an exact cgroup does not cover what is below", ex: byCgroup("/jobs"), cgroup: "/jobs/a"},
		{name: "below does not cover the path itself", ex: byCgroup("/jobs/a/*")},
		{name: "below does not cover a sibling with the same prefix", ex: byCgroup("/a/b/*"), cgroup: "/a/bc"},
		{name: "an exact cgroup does not cover a longer name", ex: byCgroup("/jobs/a"), cgroup: "/jobs/ab"},
		{name: "both given and the cgroup is another", ex: byBoth, cgroup: "/elsewhere"},
		{name: "both given and the ancestor is missing", ex: byBoth, change: func(s *scene) { s.line = s.line[:2] }},
		{name: "another rule", ex: byBoth, change: func(s *scene) { s.rule = "another" }},
		{name: "another executable", ex: byBoth, change: func(s *scene) { s.p.Exe = otherFile }},
		{name: "another device", ex: byBoth, change: func(s *scene) { s.p.Exe.Dev++ }},
		{name: "an executable not owned by root", ex: byBoth, change: func(s *scene) { s.p.ExeOwner = 1000 }},
		{name: "an executable writable by its group", ex: byBoth, change: func(s *scene) { s.p.ExeMode = 0o100775 }},
		{name: "an executable writable by others", ex: byBoth, change: func(s *scene) { s.p.ExeMode = 0o100757 }},
		{name: "the ancestor is the process itself only", ex: byLineage, change: func(s *scene) {
			s.line[0].Exe = runnerFile
			s.line = s.line[:2]
		}},
		{name: "the file of the ancestor is not owned by root", ex: byLineage, change: func(s *scene) { s.line[2].ExeOwner = 1000 }},
		{name: "the file of the ancestor is writable by its group", ex: byLineage, change: func(s *scene) { s.line[2].ExeMode = 0o100775 }},
		{name: "the file of the ancestor is writable by others", ex: byLineage, change: func(s *scene) { s.line[2].ExeMode = 0o100757 }},
		{name: "the ancestor is a kernel thread", ex: byLineage, change: func(s *scene) { s.line[2].KernelThread = true }},
		{name: "an empty lineage with an ancestor asked for", ex: byLineage, change: func(s *scene) { s.line = nil }},
		{name: "an empty lineage with a cgroup asked for", ex: byCgroup("/jobs/*"), change: func(s *scene) { s.line = nil }},
		{name: "an unknown cgroup", ex: byCgroup("/jobs/*"), change: func(s *scene) { s.line[0].Cgroup = "" }},
		{name: "a subject that is a kernel thread", ex: byBoth, change: func(s *scene) { s.p.KernelThread = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := exceptionSet(t, tt.ex)
			cgroup := tt.cgroup
			if cgroup == "" {
				cgroup = "/jobs/a"
			}
			s := scene{p: subject(), rule: DirectShell}
			s.line = lineOf(&s.p, cgroup)
			if tt.change != nil {
				tt.change(&s)
			}

			got, ok := x.match(s.rule, &s.p, s.line)
			want := []Hit{{ID: "tool"}}
			if tt.covered {
				want[0].Count = 1
				if !ok || got == nil || got.ID != "tool" {
					t.Errorf("match = %+v, %t, want the exception", got, ok)
				}
			} else if ok || got != nil {
				t.Errorf("match = %+v, %t, want nothing", got, ok)
			}
			if hits := x.Hits(); !slices.Equal(hits, want) {
				t.Errorf("Hits() = %v, want %v", hits, want)
			}
		})
	}
}

func TestTheFirstExceptionThatCoversIsTheOneCounted(t *testing.T) {
	x := exceptionSet(t,
		covering(func(ex *Exception) { ex.ID, ex.Cgroup = "elsewhere", "/elsewhere" }),
		covering(func(ex *Exception) { ex.ID = "first" }),
		covering(func(ex *Exception) { ex.ID = "second" }),
	)
	p := subject()
	for range 3 {
		if got, ok := x.match(DirectShell, &p, lineOf(&p, "/jobs/a")); !ok || got.ID != "first" {
			t.Fatalf("match = %+v, %t, want the first that covers", got, ok)
		}
	}
	want := []Hit{{ID: "elsewhere"}, {ID: "first", Count: 3}, {ID: "second"}}
	if got := x.Hits(); !slices.Equal(got, want) {
		t.Errorf("Hits() = %v, want %v", got, want)
	}
	if x.Len() != 3 {
		t.Errorf("Len() = %d, want 3", x.Len())
	}
}

func TestTheSetDoesNotChangeWithTheListItWasMadeFrom(t *testing.T) {
	list := []Exception{covering()}
	x := exceptionSet(t, list...)
	list[0].ID, list[0].Cgroup = "changed", "/elsewhere"

	p := subject()
	if got, ok := x.match(DirectShell, &p, lineOf(&p, "/jobs/a")); !ok || got.ID != "tool" {
		t.Errorf("match = %+v, %t, want the exception as it was given", got, ok)
	}
}

func TestANilSetCoversNothing(t *testing.T) {
	var x *Exceptions
	p := subject()
	if got, ok := x.match(DirectShell, &p, lineOf(&p, "/jobs/a")); ok || got != nil {
		t.Errorf("match = %+v, %t, want nothing", got, ok)
	}
	if x.Len() != 0 || x.Hits() != nil {
		t.Errorf("Len() = %d, Hits() = %v, want nothing", x.Len(), x.Hits())
	}
}
