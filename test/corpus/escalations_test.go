/*
 * @file escalations_test.go
 * @brief Tests of reading the escalations: the headers it accepts and refuses, the table made from them and the
 *        scripts themselves. No kernel and no root are needed.
 * @author Santiago Caicedo
 */

package corpus

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// escalationFile is the file name the made up escalation says it has.
const escalationFile = "sample-escalation.sh"

// The verdicts a made up escalation can end with.
const (
	rootedVerdict  = "# expect: alert\n# rule: P1\n# severity: critical\n"
	writtenVerdict = "# expect: alert\n# rule: P2\n# severity: critical\n"
	unseenVerdict  = "# expect: none\n# gap: interpreter\n"
	escalationBody = "\necho root > \"$1\" && cat \"$2\"\n"
)

// escalation returns a script with a valid header that ends with the given
// lines.
func escalation(verdict string) string {
	return "#!/bin/sh\n" +
		"# @file " + escalationFile + "\n" +
		"# @brief A shell becomes root.\n" +
		"# @author Santiago Caicedo\n" +
		"#\n" +
		"# source: a made up exploit\n" +
		"# needs:  unshare   cat \n" +
		verdict +
		escalationBody
}

// escalationAt returns a file of a made up file system holding the sample
// escalation under the given name.
func escalationAt(t *testing.T, name string) *fstest.MapFile {
	t.Helper()
	return &fstest.MapFile{Data: []byte(replaced(t, escalation(rootedVerdict), escalationFile, name))}
}

// onlyEscalation is a made up file system with that script alone.
func onlyEscalation(script string) fstest.MapFS {
	return fstest.MapFS{"escalations/" + escalationFile: {Data: []byte(script)}}
}

func TestEveryFieldOfAnEscalationIsReadAsWritten(t *testing.T) {
	tests := []struct {
		name     string
		verdict  string
		want     Escalation
		expected string
	}{
		{
			name: "one that alerts", verdict: rootedVerdict,
			want:     Escalation{Alert: true, Rule: RuleUnearned, Severity: "critical"},
			expected: "alert, critical",
		},
		{
			name: "one that writes over credentials", verdict: writtenVerdict,
			want:     Escalation{Alert: true, Rule: RuleTampered, Severity: "critical"},
			expected: "alert, critical",
		},
		{
			name: "one through the set-user-ID program", verdict: "# through: program\n# expect: alert\n# rule: P3\n# severity: critical\n",
			want:     Escalation{Through: ThroughProgram, Alert: true, Rule: RuleForeign, Severity: "critical"},
			expected: "alert, critical",
		},
		{
			name: "one that raises nothing keeps its gap", verdict: unseenVerdict,
			want:     Escalation{Gap: GapInterpreter},
			expected: "none",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := escalation(tt.verdict)
			got, err := loadEscalations(onlyEscalation(script))
			if err != nil {
				t.Fatalf("loadEscalations: %v", err)
			}
			want := tt.want
			want.Name, want.Script = "sample-escalation", []byte(script)
			if want.Through == "" {
				want.Through = ThroughModule
			}
			want.Brief, want.Source = "A shell becomes root.", "a made up exploit"
			want.Needs = []string{"unshare", "cat"}
			if !reflect.DeepEqual(got, []Escalation{want}) {
				t.Fatalf("loadEscalations = %+v, want %+v", got, want)
			}
			if got[0].Expected() != tt.expected {
				t.Errorf("Expected() = %q, want %q", got[0].Expected(), tt.expected)
			}
		})
	}
}

func TestAnEscalationHeaderThatIsWrongIsRefused(t *testing.T) {
	const (
		brief  = "# @brief A shell becomes root.\n"
		source = "# source: a made up exploit\n"
	)
	tests := []struct {
		name        string
		verdict     string
		old         string
		replacement string
		want        string
	}{
		{"the name of another file", rootedVerdict, escalationFile, "other.sh", `@file says "other.sh"`},
		{"no author", rootedVerdict, "# @author Santiago Caicedo\n", "", "there is no @author"},
		{"an unknown field", rootedVerdict, source, "# mode: bind-tcp\n" + source, `"mode" is not a field of an escalation`},
		{"no brief", rootedVerdict, brief, "", "@brief must be a sentence"},
		{"a brief with no full stop", rootedVerdict, "becomes root.", "becomes root", "@brief must be a sentence"},
		{"a brief with a vertical bar", rootedVerdict, "A shell", "A | shell", "must not contain a vertical bar"},
		{"a source with a vertical bar", rootedVerdict, "made up", "made | up", "must not contain a vertical bar"},
		{"no source", rootedVerdict, source, "", "source is empty"},
		{"no needs", rootedVerdict, "# needs:  unshare   cat \n", "", "needs is empty"},
		{"an unknown way in", rootedVerdict + "# through: door\n", "", "", `"door" is not a way in`},
		{"no verdict", "", "", "", `expect says "", want alert or none`},
		{"an unknown verdict", "# expect: maybe\n", "", "", `expect says "maybe", want alert or none`},
		{"a rule of shells", rootedVerdict, "rule: P1", "rule: R1", `"R1" is not a rule that finds escalations`},
		{"an alert with no rule", rootedVerdict, "# rule: P1\n", "", `"" is not a rule that finds escalations`},
		{"a severity below critical", rootedVerdict, "critical", "high", `severity says "high", and P1 has none like that`},
		{"an alert with no severity", rootedVerdict, "# severity: critical\n", "", `severity says ""`},
		{"an alert with a gap", rootedVerdict + "# gap: interpreter\n", "", "", "an alert is expected and there is a gap"},
		{"nothing expected with a rule", unseenVerdict + "# rule: P1\n", "", "",
			"nothing is expected and there is a rule or a severity"},
		{"nothing expected with a severity", unseenVerdict + "# severity: critical\n", "", "",
			"nothing is expected and there is a rule or a severity"},
		{"nothing expected and no gap", "# expect: none\n", "", "", `"" is not a reason for raising nothing`},
		{"a gap of the shells", unseenVerdict, "interpreter", "moments", `"moments" is not a reason for raising nothing`},
		// The form of the header is checked before its fields.
		{"another interpreter", rootedVerdict, "#!/bin/sh", "#!/bin/bash", "first line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := replaced(t, escalation(tt.verdict), tt.old, tt.replacement)
			list, err := loadEscalations(onlyEscalation(script))
			if err == nil {
				t.Fatalf("loadEscalations accepted:\n%s", script)
			}
			if !strings.HasPrefix(err.Error(), "escalations/"+escalationFile+": ") {
				t.Errorf("error = %q, want it to start with the file", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
			if list != nil {
				t.Errorf("list = %+v, want none with an error", list)
			}
		})
	}
}

func TestOnlyTheScriptsOfTheEscalationsAreLoadedInTheOrderOfTheirNames(t *testing.T) {
	fsys := fstest.MapFS{
		"escalations/zeta.sh":         escalationAt(t, "zeta.sh"),
		"escalations/alpha.sh":        escalationAt(t, "alpha.sh"),
		"escalations/mid.sh":          escalationAt(t, "mid.sh"),
		"escalations/notes.md":        {Data: []byte("not a script")},
		"escalations/alpha.sh.orig":   {Data: []byte("not a script")},
		"escalations/deeper/inner.sh": {Data: []byte("not read")},
		"shells/other.sh":             {Data: []byte("not read")},
		"outside.sh":                  {Data: []byte("not read")},
	}

	list, err := loadEscalations(fsys)
	if err != nil {
		t.Fatalf("loadEscalations: %v", err)
	}
	names := make([]string, 0, len(list))
	for i := range list {
		names = append(names, list[i].Name)
	}
	if want := []string{"alpha", "mid", "zeta"}; !slices.Equal(names, want) {
		t.Errorf("names = %v, want %v", names, want)
	}
}

func TestADirectoryWithNoEscalationsGivesAnEmptyList(t *testing.T) {
	list, err := loadEscalations(fstest.MapFS{"escalations/notes.md": {}})
	if err != nil {
		t.Fatalf("loadEscalations: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("list = %+v, want it empty", list)
	}
}

func TestTheTableOfEscalationsSaysWhatIsExpectedOfEach(t *testing.T) {
	const header = "| Escalation | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n"
	tests := []struct {
		name string
		list []Escalation
		want string
	}{
		{name: "none", want: header},
		{
			name: "one that alerts and one that does not",
			list: []Escalation{
				{Name: "one", Brief: "First.", Source: "here", Alert: true, Rule: RuleUnearned, Severity: "critical"},
				{Name: "two", Brief: "Second.", Source: "there", Gap: GapInterpreter},
				{Name: "three", Brief: "Third.", Source: "a book", Alert: true, Rule: RuleTampered, Severity: "critical"},
			},
			want: header +
				"| [`one`](../test/corpus/escalations/one.sh) | First. | here | alert, critical, by P1 |\n" +
				"| [`two`](../test/corpus/escalations/two.sh) | Second. | there | none: read by an interpreter |\n" +
				"| [`three`](../test/corpus/escalations/three.sh) | Third. | a book | alert, critical, by P2 |\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EscalationTable(tt.list); got != tt.want {
				t.Errorf("EscalationTable =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// escalationsOfTheProject loads the real escalations.
func escalationsOfTheProject(t *testing.T) []Escalation {
	t.Helper()
	list, err := Escalations()
	if err != nil {
		t.Fatalf("Escalations: %v", err)
	}
	return list
}

func TestAtLeastFourEscalationsExpectAnAlert(t *testing.T) {
	list := escalationsOfTheProject(t)
	alerts := 0
	for i := range list {
		if list[i].Alert {
			alerts++
		}
	}
	if alerts < 4 {
		t.Errorf("%d escalations expect an alert, want at least 4", alerts)
	}
}

func TestTheEscalationsTryEveryRuleOfPrivileges(t *testing.T) {
	list := escalationsOfTheProject(t)
	rules := map[string]int{}
	for i := range list {
		rules[list[i].Rule]++
	}
	if rules[RuleUnearned] == 0 || rules[RuleTampered] == 0 || rules[RuleForeign] == 0 || rules[RuleUntrusted] == 0 || rules[RuleHelper] == 0 {
		t.Errorf("escalations by rule = %v, want some for each", rules)
	}
}

func TestTheNamesOfTheEscalationsAreUniqueWordsSeparatedByHyphens(t *testing.T) {
	list := escalationsOfTheProject(t)
	shape := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for i := range list {
		name := list[i].Name
		if !shape.MatchString(name) {
			t.Errorf("%q is not lower-case words separated by hyphens", name)
		}
		if seen[name] {
			t.Errorf("%q names two escalations", name)
		}
		seen[name] = true
	}
}

func TestEveryProgramAnEscalationNeedsAppearsInItsScript(t *testing.T) {
	list := escalationsOfTheProject(t)
	for i := range list {
		e := &list[i]
		words := bodyWords(e.Script)
		for _, program := range e.Needs {
			// The first line of every script names the shell that runs it.
			if program != "sh" && !slices.Contains(words, program) {
				t.Errorf("%s needs %q, which its script never names", e.Name, program)
			}
		}
	}
}

func TestEveryEscalationUsesBothOfItsArguments(t *testing.T) {
	list := escalationsOfTheProject(t)
	for i := range list {
		e := &list[i]
		for _, argument := range []string{`"$1"`, `"$2"`} {
			if !strings.Contains(string(e.Script), argument) {
				t.Errorf("%s never uses %s", e.Name, argument)
			}
		}
	}
}

func TestEveryEscalationScriptIsExecutableAndValidShell(t *testing.T) {
	const shell = "/bin/sh"
	files, err := filepath.Glob(filepath.Join(escalationsDirectory, "*.sh"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if want := len(escalationsOfTheProject(t)); len(files) != want || want == 0 {
		t.Fatalf("%d scripts on disk, %d loaded", len(files), want)
	}
	for _, script := range files {
		t.Run(filepath.Base(script), func(t *testing.T) {
			info, err := os.Stat(script)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Errorf("mode %v, want it executable", info.Mode())
			}
			if _, err := os.Stat(shell); err != nil {
				t.Skipf("there is no sh to check the syntax with: %v", err)
			}
			if out, err := exec.Command(shell, "-n", script).CombinedOutput(); err != nil {
				t.Errorf("sh -n: %v\n%s", err, out)
			}
		})
	}
}
