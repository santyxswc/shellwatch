/*
 * @file loads_test.go
 * @brief Tests of reading the loads: the headers it accepts and refuses, the table made from them and the scripts
 *        themselves. No kernel and no root are needed.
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

// loadFile is the file name the made up load says it has.
const loadFile = "sample-load.sh"

// The verdicts a made up load can end with.
const (
	moduleVerdict   = "# expect: alert\n# rule: K1\n# severity: high\n"
	programVerdict  = "# expect: alert\n# rule: K2\n# severity: medium\n"
	ordinaryVerdict = "# expect: none\n# quiet: ordinary\n"
	loadBody        = "\ninsmod \"$1\" && echo loaded\n: \"$2\"\n"
)

// loadScript returns a script with a valid header that ends with the given lines.
func loadScript(verdict string) string {
	return "#!/bin/sh\n" +
		"# @file " + loadFile + "\n" +
		"# @brief A module is loaded.\n" +
		"# @author Santiago Caicedo\n" +
		"#\n" +
		"# source: a made up rootkit\n" +
		"# needs:  insmod   rmmod \n" +
		verdict +
		loadBody
}

// onlyLoad is a made up file system with that script alone.
func onlyLoad(script string) fstest.MapFS {
	return fstest.MapFS{"loads/" + loadFile: {Data: []byte(script)}}
}

func TestEveryFieldOfALoadIsReadAsWritten(t *testing.T) {
	tests := []struct {
		name     string
		verdict  string
		want     Load
		expected string
		missed   bool
	}{
		{name: "a module", verdict: moduleVerdict, want: Load{Alert: true, Rule: RuleModule, Severity: "high"}, expected: "alert, high"},
		{
			name: "a module of little weight", verdict: "# expect: alert\n# rule: K1\n# severity: low\n",
			want: Load{Alert: true, Rule: RuleModule, Severity: "low"}, expected: "alert, low",
		},
		{name: "a program", verdict: programVerdict, want: Load{Alert: true, Rule: RuleProgram, Severity: "medium"}, expected: "alert, medium"},
		{name: "what a system does", verdict: ordinaryVerdict, want: Load{Quiet: QuietOrdinary}, expected: "none"},
		{name: "a classic filter", verdict: "# expect: none\n# quiet: classic\n", want: Load{Quiet: QuietClassic}, expected: "none", missed: true},
		{name: "a narrow type", verdict: "# expect: none\n# quiet: narrow\n", want: Load{Quiet: QuietNarrow}, expected: "none", missed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := loadScript(tt.verdict)
			list, err := loadLoads(onlyLoad(script))
			if err != nil || len(list) != 1 {
				t.Fatalf("loadLoads: %d loads, %v", len(list), err)
			}
			want := tt.want
			want.Name, want.Script = "sample-load", []byte(script)
			want.Brief, want.Source, want.Needs = "A module is loaded.", "a made up rootkit", []string{"insmod", "rmmod"}
			if !reflect.DeepEqual(list[0], want) {
				t.Errorf("load = %+v\nwant   %+v", list[0], want)
			}
			if got := list[0].Expected(); got != tt.expected {
				t.Errorf("Expected() = %q, want %q", got, tt.expected)
			}
			if got := list[0].Missed(); got != tt.missed {
				t.Errorf("Missed() = %v, want %v", got, tt.missed)
			}
		})
	}
}

func TestALoadHeaderThatIsWrongIsRefused(t *testing.T) {
	valid := loadScript(moduleVerdict)
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{"another file name", replaced(t, valid, loadFile, "other.sh"), `@file says "other.sh"`},
		{"no author", replaced(t, valid, "# @author Santiago Caicedo\n", ""), "there is no @author"},
		{"a brief that is no sentence", replaced(t, valid, "is loaded.", "is loaded"), "@brief must be a sentence"},
		{"a bar in the source", replaced(t, valid, "made up", "made | up"), "must not contain a vertical bar"},
		{"no source", replaced(t, valid, "# source: a made up rootkit\n", ""), "source is empty"},
		{"no needs", replaced(t, valid, "# needs:  insmod   rmmod \n", ""), "needs is empty"},
		{"an unknown field", replaced(t, valid, "# expect:", "# through: module\n# expect:"), `"through" is not a field of a load`},
		{"an unknown verdict", replaced(t, valid, "expect: alert", "expect: maybe"), `expect says "maybe"`},
		{"a rule of something else", replaced(t, valid, "rule: K1", "rule: P1"), `"P1" is not a rule about code in the kernel`},
		{"a severity the rule never has", loadScript("# expect: alert\n# rule: K2\n# severity: low\n"), `severity says "low", and K2 has none like that`},
		{"an alert with a reason for none", loadScript(moduleVerdict + "# quiet: ordinary\n"), "an alert is expected and there is a reason for none"},
		{"nothing expected, with a rule", loadScript("# expect: none\n# rule: K1\n# quiet: ordinary\n"), "nothing is expected and there is a rule or a severity"},
		{"nothing expected, with no reason", loadScript("# expect: none\n"), `"" is not a reason for raising nothing`},
		{"nothing expected, with a reason nobody knows", loadScript("# expect: none\n# quiet: lucky\n"), `"lucky" is not a reason for raising nothing`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := loadLoads(onlyLoad(tt.script))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("loadLoads = %+v, %v; want an error that says %q", list, err, tt.want)
			}
		})
	}
}

func TestOnlyTheScriptsOfTheLoadsAreLoadedInTheOrderOfTheirNames(t *testing.T) {
	at := func(name string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(replaced(t, loadScript(programVerdict), loadFile, name))}
	}
	fsys := fstest.MapFS{
		"loads/b.sh":      at("b.sh"),
		"loads/a.sh":      at("a.sh"),
		"loads/notes.txt": {Data: []byte("not a script")},
		"other/c.sh":      at("c.sh"),
	}
	list, err := loadLoads(fsys)
	if err != nil {
		t.Fatalf("loadLoads: %v", err)
	}
	if len(list) != 2 || list[0].Name != "a" || list[1].Name != "b" {
		t.Errorf("loads = %+v, want a and b", list)
	}
	if list, err := loadLoads(fstest.MapFS{}); err != nil || len(list) != 0 {
		t.Errorf("an empty directory gives %+v, %v", list, err)
	}
}

func TestTheTableOfLoadsSaysWhatIsExpectedOfEach(t *testing.T) {
	list := []Load{
		{Name: "a", Brief: "Does a.", Source: "from a", Alert: true, Rule: RuleModule, Severity: "high"},
		{Name: "b", Brief: "Does b.", Source: "from b", Quiet: QuietOrdinary},
		{Name: "c", Brief: "Does c.", Source: "from c", Quiet: QuietClassic},
	}
	want := "| Load | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n" +
		"| [`a`](../test/corpus/loads/a.sh) | Does a. | from a | alert, high, by K1 |\n" +
		"| [`b`](../test/corpus/loads/b.sh) | Does b. | from b | none: what a system does by itself |\n" +
		"| [`c`](../test/corpus/loads/c.sh) | Does c. | from c | none: missed, a classic filter is not loaded as a program |\n"
	if got := LoadTable(list); got != want {
		t.Errorf("LoadTable =\n%s\nwant\n%s", got, want)
	}
}

// loadsOfTheProject returns the loads that are in the repository.
func loadsOfTheProject(t *testing.T) []Load {
	t.Helper()
	list, err := Loads()
	if err != nil {
		t.Fatalf("Loads: %v", err)
	}
	return list
}

func TestTheLoadsTryBothRulesAndBothKindsOfSilence(t *testing.T) {
	list := loadsOfTheProject(t)
	seen := map[string]int{}
	for i := range list {
		l := &list[i]
		switch {
		case l.Alert:
			seen[l.Rule+" "+l.Severity]++
		case l.Missed():
			seen["missed"]++
		default:
			seen["ordinary"]++
		}
	}
	for _, want := range []string{"K1 low", "K1 medium", "K1 high", "K2 medium", "K2 high", "missed", "ordinary"} {
		if seen[want] == 0 {
			t.Errorf("no load expects %s: %v", want, seen)
		}
	}
}

func TestTheNamesOfTheLoadsAreUniqueWordsSeparatedByHyphens(t *testing.T) {
	list := loadsOfTheProject(t)
	shape := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for i := range list {
		name := list[i].Name
		if !shape.MatchString(name) {
			t.Errorf("%q is not words separated by hyphens", name)
		}
		if seen[name] {
			t.Errorf("%q is there twice", name)
		}
		seen[name] = true
	}
}

func TestEveryProgramALoadNeedsAppearsInItsScript(t *testing.T) {
	list := loadsOfTheProject(t)
	for i := range list {
		l := &list[i]
		words := bodyWords(l.Script)
		for _, program := range l.Needs {
			if !slices.Contains(words, program) {
				t.Errorf("%s needs %q, which its script never names", l.Name, program)
			}
		}
	}
}

func TestEveryLoadUsesBothOfItsArgumentsAndSaysWhenItIsDone(t *testing.T) {
	list := loadsOfTheProject(t)
	for i := range list {
		l := &list[i]
		for _, word := range []string{`"$1"`, `"$2`, "loaded"} {
			if !strings.Contains(string(l.Script), word) {
				t.Errorf("%s never uses %s", l.Name, word)
			}
		}
	}
}

func TestEveryLoadScriptIsExecutableAndValidShell(t *testing.T) {
	const shell = "/bin/sh"
	files, err := filepath.Glob(filepath.Join(loadsDirectory, "*.sh"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if want := len(loadsOfTheProject(t)); len(files) != want || want == 0 {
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
