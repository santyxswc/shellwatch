/*
 * @file benign_test.go
 * @brief Tests of reading the benign suite: the headers it accepts and refuses, the table made from it and the
 *        scripts themselves. No kernel and no root are needed.
 * @author Santiago Caicedo
 */

package corpus

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// scenarioFile is the file name the made up scenario says it has.
const scenarioFile = "sample-work.sh"

// scenario returns a script of the benign suite with a valid header that ends
// with the given lines.
func scenario(exception string) string {
	return "#!/bin/sh\n" +
		"# @file " + scenarioFile + "\n" +
		"# @brief A command is run.\n" +
		"# @author Santiago Caicedo\n" +
		"#\n" +
		"# needs:  ssh   sshd \n" +
		exception +
		"\n" +
		"ssh host true\n"
}

func TestEveryFieldOfAScenarioIsReadAsWrittenInTheOrderOfTheNames(t *testing.T) {
	plain := replaced(t, scenario(""), scenarioFile, "alpha.sh")
	excepted := replaced(t, scenario("# excepted:  a   b \n# relays:  d \n# copies:  e \n# below: c\n"), scenarioFile, "zeta.sh")
	fsys := fstest.MapFS{
		"benign/zeta.sh":  {Data: []byte(excepted)},
		"benign/alpha.sh": {Data: []byte(plain)},
	}

	got, err := loadScenarios(fsys)
	if err != nil {
		t.Fatalf("loadScenarios: %v", err)
	}
	want := []Scenario{
		{
			Name:     "alpha",
			Script:   []byte(plain),
			Brief:    "A command is run.",
			Needs:    []string{"ssh", "sshd"},
			Excepted: []string{},
			Relays:   []string{},
			Copies:   []string{},
		},
		{
			Name:     "zeta",
			Script:   []byte(excepted),
			Brief:    "A command is run.",
			Needs:    []string{"ssh", "sshd"},
			Excepted: []string{"a", "b"},
			Relays:   []string{"d"},
			Copies:   []string{"e"},
			Below:    "c",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("loadScenarios = %+v, want %+v", got, want)
	}
}

func TestAScenarioHeaderThatIsWrongIsRefused(t *testing.T) {
	const exception = "# excepted: a b\n# below: c\n"
	tests := []struct {
		name        string
		old         string
		replacement string
		want        string
	}{
		{"an unknown field", "# needs:", "# severity: high\n# needs:", `"severity" is not a field of a scenario`},
		{"the name of another file", scenarioFile, "other.sh", `@file says "other.sh"`},
		{"no author", "# @author Santiago Caicedo\n", "", "no @author"},
		{"no brief", "# @brief A command is run.\n", "", "@brief must be a sentence"},
		{"a brief with no full stop", "is run.", "is run", "@brief must be a sentence"},
		{"a brief with a vertical bar", "is run.", "is | run.", "must not contain a vertical bar"},
		{"no needs", "# needs:  ssh   sshd \n", "", "needs is empty"},
		{"excepted without below", "# below: c\n", "", "excepted, relays or copies is given and below is not"},
		{"relays without below", exception, "# relays: d\n", "excepted, relays or copies is given and below is not"},
		{"copies without below", exception, "# copies: d\n", "excepted, relays or copies is given and below is not"},
		{"below with nothing declared", "# excepted: a b\n", "", "below is given and none of excepted, relays and copies is"},
		{"a copy that is a path", "# below: c", "# copies: /usr/bin/d\n# below: c", `"/usr/bin/d" is not the name of a program`},
		{"a relay that is a path", "# below: c", "# relays: /usr/lib/d\n# below: c", `"/usr/lib/d" is not the name of a program`},
		{"below with two programs", "# below: c", "# below: c d", "below names more than one program"},
		{"below that is a path", "# below: c", "# below: /usr/sbin/c", `"/usr/sbin/c" is not the name of a program`},
		{"an excepted name with a vertical bar", "# excepted: a b", "# excepted: a|b", `"a|b" is not the name of a program`},
		{"an excepted name that is the directory", "# excepted: a b", "# excepted: a ..", `".." is not the name of a program`},
		{"another interpreter", "#!/bin/sh", "#!/bin/bash", "first line"},
		{"lines that end with a carriage return", "# below: c\n", "# below: c\r\n", "carriage return"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := replaced(t, scenario(exception), tt.old, tt.replacement)
			list, err := loadScenarios(fstest.MapFS{"benign/" + scenarioFile: {Data: []byte(script)}})
			if err == nil {
				t.Fatalf("loadScenarios accepted:\n%s", script)
			}
			if !strings.HasPrefix(err.Error(), "benign/"+scenarioFile+": ") {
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

func TestOnlyTheScriptsOfTheScenarioDirectoryAreLoaded(t *testing.T) {
	fsys := fstest.MapFS{
		"benign/" + scenarioFile: {Data: []byte(scenario(""))},
		"benign/notes.md":        {Data: []byte("not a script")},
		"benign/other.sh.orig":   {Data: []byte("not a script")},
		"benign/lib/common.sh":   {Data: []byte("not a scenario")},
		"outside.sh":             {Data: []byte("not read")},
	}

	list, err := loadScenarios(fsys)
	if err != nil {
		t.Fatalf("loadScenarios: %v", err)
	}
	if len(list) != 1 || list[0].Name != "sample-work" {
		t.Errorf("list = %+v, want only sample-work", list)
	}
}

// scenarioTableHeader is the two rows every table of scenarios starts with.
const scenarioTableHeader = "| Scenario | What it does | Handed a connection by design | Drives a shell by design | Runs a copy of itself by design |\n" +
	"| --- | --- | --- | --- | --- |\n"

func TestTheTableOfNoScenariosIsOnlyItsHeader(t *testing.T) {
	if got := ScenarioTable(nil); got != scenarioTableHeader {
		t.Errorf("ScenarioTable(nil) = %q, want %q", got, scenarioTableHeader)
	}
}

func TestTheTableHasARowForEachScenarioWithWhatIsHandedAConnection(t *testing.T) {
	list := []Scenario{
		{Name: "one", Brief: "First."},
		{Name: "two", Brief: "Second.", Excepted: []string{"a"}, Below: "c"},
		{Name: "three", Brief: "Third.", Excepted: []string{"a", "b"}, Relays: []string{"b"}, Below: "c"},
		{Name: "four", Brief: "Fourth.", Relays: []string{"d", "e"}, Below: "f"},
		{Name: "five", Brief: "Fifth.", Copies: []string{"g"}, Below: "h"},
	}
	want := scenarioTableHeader +
		"| [`one`](../test/corpus/benign/one.sh) | First. | nothing | nothing | nothing |\n" +
		"| [`two`](../test/corpus/benign/two.sh) | Second. | `a`, below `c` | nothing | nothing |\n" +
		"| [`three`](../test/corpus/benign/three.sh) | Third. | `a`, `b`, below `c` | `b`, below `c` | nothing |\n" +
		"| [`four`](../test/corpus/benign/four.sh) | Fourth. | nothing | `d`, `e`, below `f` | nothing |\n" +
		"| [`five`](../test/corpus/benign/five.sh) | Fifth. | nothing | nothing | `g`, below `h` |\n"

	if got := ScenarioTable(list); got != want {
		t.Errorf("ScenarioTable =\n%s\nwant\n%s", got, want)
	}
}

// suiteOfTheProject loads the real benign suite.
func suiteOfTheProject(t *testing.T) []Scenario {
	t.Helper()
	list, err := Scenarios()
	if err != nil {
		t.Fatalf("Scenarios: %v", err)
	}
	return list
}

// sharedByTheScenarios returns what the scenarios of the project source.
func sharedByTheScenarios(t *testing.T) []byte {
	t.Helper()
	files, err := Library()
	if err != nil {
		t.Fatalf("Library: %v", err)
	}
	common := files[path.Join(libraryDirectory, "common.sh")]
	if len(common) == 0 {
		t.Fatalf("Library has no lib/common.sh, or it is empty")
	}
	return common
}

func TestTheSuiteHasAtLeastTwelveScenarios(t *testing.T) {
	if got := len(suiteOfTheProject(t)); got < 12 {
		t.Errorf("%d scenarios, want at least 12", got)
	}
}

func TestTheNamesOfTheScenariosAreUniqueWordsSeparatedByHyphens(t *testing.T) {
	list := suiteOfTheProject(t)
	shape := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for i := range list {
		name := list[i].Name
		if !shape.MatchString(name) {
			t.Errorf("%q is not lower-case words separated by hyphens", name)
		}
		if seen[name] {
			t.Errorf("%q names two scenarios", name)
		}
		seen[name] = true
	}
}

func TestEveryScenarioSourcesTheSharedLibrary(t *testing.T) {
	const source = `. "$(dirname "$0")/lib/common.sh"`
	sharedByTheScenarios(t)
	list := suiteOfTheProject(t)
	for i := range list {
		if !slices.Contains(strings.Split(string(list[i].Script), "\n"), source) {
			t.Errorf("%s has no line %q", list[i].Name, source)
		}
	}
}

func TestEveryProgramAScenarioNeedsAppearsInItsScriptOrTheLibrary(t *testing.T) {
	// scp and ansible start ssh themselves, so no script has to name it.
	startedByAnother := map[string]string{"ansible-command": "ssh", "scp-copy": "ssh"}
	shared := bodyWords(sharedByTheScenarios(t))
	list := suiteOfTheProject(t)
	for i := range list {
		s := &list[i]
		words := bodyWords(s.Script)
		for _, program := range s.Needs {
			if program == startedByAnother[s.Name] {
				continue
			}
			if !slices.Contains(words, program) && !slices.Contains(shared, program) {
				t.Errorf("%s needs %q, which neither its script nor the library names", s.Name, program)
			}
		}
	}
}

// scenariosOnDisk returns the paths of the scripts as they are in the tree,
// one for each scenario of the suite.
func scenariosOnDisk(t *testing.T) []string {
	t.Helper()
	list := suiteOfTheProject(t)
	if len(list) == 0 {
		t.Fatal("the suite is empty")
	}
	files := make([]string, 0, len(list))
	for i := range list {
		files = append(files, filepath.Join(benignDirectory, list[i].Name+".sh"))
	}
	return files
}

func TestEveryScenarioScriptIsExecutable(t *testing.T) {
	for _, script := range scenariosOnDisk(t) {
		info, err := os.Stat(script)
		if err != nil {
			t.Errorf("stat: %v", err)
			continue
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s: mode %v, want it executable", script, info.Mode())
		}
	}
}

func TestEveryScenarioScriptIsValidShell(t *testing.T) {
	const shell = "/bin/sh"
	if _, err := os.Stat(shell); err != nil {
		t.Skipf("there is no sh to check the syntax with: %v", err)
	}
	for _, script := range scenariosOnDisk(t) {
		if out, err := exec.Command(shell, "-n", script).CombinedOutput(); err != nil {
			t.Errorf("sh -n %s: %v\n%s", script, err, out)
		}
	}
}

func TestAnExceptionOfTheSuiteNamesWhatItIsBelow(t *testing.T) {
	list := suiteOfTheProject(t)
	declared, relays := 0, 0
	for i := range list {
		s := &list[i]
		if len(s.Excepted)+len(s.Relays) == 0 {
			continue
		}
		declared++
		if s.Below == "" {
			t.Errorf("%s declares %v and %v, and no program they descend from", s.Name, s.Excepted, s.Relays)
		}
		if len(s.Relays) > 0 {
			relays++
		}
	}
	if declared == 0 {
		t.Error("no scenario declares a program that is handed a connection by design")
	}
	if relays == 0 {
		t.Error("no scenario declares a program that drives a shell by design")
	}
}
