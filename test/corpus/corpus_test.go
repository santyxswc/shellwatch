/*
 * @file corpus_test.go
 * @brief Tests of reading the attack corpus: the headers it accepts and refuses, the table made from it and the
 *        scripts themselves. No kernel and no root are needed.
 * @author Santiago Caicedo
 */

package corpus

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"unicode"
)

// sampleFile is the file name the made up technique says it has.
const sampleFile = "sample-shell.sh"

// The verdicts a made up header can end with.
const (
	alertVerdict = "# expect: alert\n# rule: R1\n# severity: critical\n"
	noneVerdict  = "# expect: none\n# gap: moments\n"
)

// sample returns a script with a valid header that ends with the given lines.
func sample(verdict string) string {
	return "#!/bin/sh\n" +
		"# @file " + sampleFile + "\n" +
		"# @brief Sh is started on a connection.\n" +
		"# @author Santiago Caicedo\n" +
		"#\n" +
		"# source: a made up example\n" +
		"# mode: bind-tcp\n" +
		"# needs:  bash   mkfifo \n" +
		verdict +
		"\n" +
		"exec sh -i\n"
}

// replaced returns the script with one piece of it changed, and fails when the
// piece is not there, so that a case never tests a change it did not make.
// Replacing nothing with nothing leaves the script as it is.
func replaced(t *testing.T, script, old, replacement string) string {
	t.Helper()
	if !strings.Contains(script, old) {
		t.Fatalf("the script has no %q to replace", old)
	}
	return strings.Replace(script, old, replacement, 1)
}

func TestEveryFieldOfAHeaderIsReadAsWritten(t *testing.T) {
	script := sample("# command: builtin\n" + alertVerdict)

	got, err := parse(sampleFile, []byte(script))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := Technique{
		Name:     "sample-shell",
		Script:   []byte(script),
		Brief:    "Sh is started on a connection.",
		Source:   "a made up example",
		Mode:     BindTCP,
		Needs:    []string{"bash", "mkfifo"},
		Builtin:  true,
		Alert:    true,
		Rule:     RuleDirect,
		Severity: "critical",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parse = %+v, want %+v", got, want)
	}
}

func TestATechniqueCanNameTheNamelessProgramAloneOrWithAnotherDetection(t *testing.T) {
	tests := []struct {
		name, verdict, rule, also string
	}{
		{"alone", "# expect: alert\n# rule: X1\n# severity: high\n", RuleNameless, ""},
		{"after the first detection", "# expect: alert\n# rule: R1\n# severity: high\n# also: X1\n", RuleDirect, RuleNameless},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parse(sampleFile, []byte(sample(tt.verdict)))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !got.Alert || got.Rule != tt.rule || got.Also != tt.also || got.Expected() != "alert, high" {
				t.Errorf("alert %v by %q and %q, expected %q", got.Alert, got.Rule, got.Also, got.Expected())
			}
		})
	}
}

func TestATechniqueThatExpectsNothingKeepsItsGap(t *testing.T) {
	for _, gap := range []string{GapMoments, GapImplant, GapName, GapArguments, GapChain} {
		t.Run(gap, func(t *testing.T) {
			script := sample("# expect: none\n# gap: " + gap + "\n")
			got, err := parse(sampleFile, []byte(script))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got.Alert || got.Builtin || got.Severity != "" || got.Gap != gap {
				t.Errorf("alert, builtin, severity, gap = %v, %v, %q, %q; want false, false, \"\", %q",
					got.Alert, got.Builtin, got.Severity, got.Gap, gap)
			}
			if got.Expected() != "none" {
				t.Errorf("Expected() = %q, want %q", got.Expected(), "none")
			}
		})
	}
}

func TestTheExpectedVerdictNamesTheSeverityOfAnAlert(t *testing.T) {
	for _, severity := range []string{"low", "medium", "high", "critical"} {
		t.Run(severity, func(t *testing.T) {
			script := sample("# expect: alert\n# rule: R2\n# severity: " + severity + "\n")
			got, err := parse(sampleFile, []byte(script))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if want := "alert, " + severity; got.Expected() != want {
				t.Errorf("Expected() = %q, want %q", got.Expected(), want)
			}
		})
	}
}

func TestEveryModeIsAccepted(t *testing.T) {
	for _, mode := range []Mode{ReverseTCP, ReverseTCP6, ReverseUDP, BindTCP} {
		t.Run(string(mode), func(t *testing.T) {
			script := replaced(t, sample(alertVerdict), "bind-tcp", string(mode))
			got, err := parse(sampleFile, []byte(script))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got.Mode != mode {
				t.Errorf("mode = %q, want %q", got.Mode, mode)
			}
		})
	}
}

func TestAHeaderThatIsWrongIsRefused(t *testing.T) {
	tests := []struct {
		name        string
		verdict     string
		old         string
		replacement string
		want        string
	}{
		{"another interpreter", alertVerdict, "#!/bin/sh", "#!/bin/bash", "first line"},
		{"no interpreter line", alertVerdict, "#!/bin/sh\n", "", "first line"},
		{"the name of another file", alertVerdict, sampleFile, "other.sh", `@file says "other.sh"`},
		{"no file name", alertVerdict, "# @file " + sampleFile + "\n", "", `@file says ""`},
		{"no author", alertVerdict, "# @author Santiago Caicedo\n", "", "no @author"},
		{"no brief", alertVerdict, "# @brief Sh is started on a connection.\n", "", "@brief must be a sentence"},
		{"a brief with no full stop", alertVerdict, "connection.", "connection", "@brief must be a sentence"},
		{"no source", alertVerdict, "# source: a made up example\n", "", "no source"},
		{"no needs", alertVerdict, "# needs:  bash   mkfifo \n", "", "needs is empty"},
		{"an unknown mode", alertVerdict, "bind-tcp", "bind-udp", `no mode "bind-udp"`},
		{"no mode", alertVerdict, "# mode: bind-tcp\n", "", `no mode ""`},
		{"an unknown field", alertVerdict, "# source:", "# serverity: low\n# source:", `"serverity" is not a field`},
		{"a field given twice", alertVerdict, "# mode: bind-tcp\n", "# mode: bind-tcp\n# mode: bind-tcp\n",
			`gives "mode" a second time`},
		{"a field without its colon", alertVerdict, "# mode: bind-tcp\n", "# mode bind-tcp\n",
			`"mode" is not followed by a colon`},
		{"an empty file", alertVerdict, sample(alertVerdict), "", "first line"},
		{"lines that end with a carriage return", alertVerdict, "# mode: bind-tcp\n", "# mode: bind-tcp\r\n",
			"carriage return"},
		{"a brief with a vertical bar", alertVerdict, "Sh is started", "Sh is | started", "must not contain a vertical bar"},
		{"a source with a vertical bar", alertVerdict, "a made up example", "a made up | example",
			"must not contain a vertical bar"},
		{"a name with no value", alertVerdict, "# mode: bind-tcp", "# mode:", "line 7 has a name and no value"},
		{"an unknown command", "# command: external\n" + alertVerdict, "", "", `no command "external"`},
		{"no verdict", "", "", "", `expect is ""`},
		{"an unknown verdict", "# expect: maybe\n", "", "", `expect is "maybe"`},
		{"an alert with no severity", "# expect: alert\n# rule: R1\n", "", "", `no severity ""`},
		{"an alert with an unknown severity", "# expect: alert\n# rule: R1\n# severity: urgent\n", "", "",
			`no severity "urgent"`},
		{"an alert with no rule", "# expect: alert\n# severity: high\n", "", "", `the rule is ""`},
		{"an alert with an unknown rule", "# expect: alert\n# rule: R9\n# severity: high\n", "", "", `the rule is "R9"`},
		{"an alert that also names the same rule", alertVerdict + "# also: R1\n", "", "", `also is "R1"`},
		{"an alert that also names an unknown rule", alertVerdict + "# also: X9\n", "", "", `also is "X9"`},
		{"nothing expected with a second rule", noneVerdict + "# also: X1\n", "", "",
			"nothing is expected and a severity or a rule is given"},
		{"an alert with a gap", alertVerdict + "# gap: moments\n", "", "", "an alert is expected and a gap is given"},
		{"nothing expected and no gap", "# expect: none\n", "", "", `the gap is ""`},
		{"nothing expected and an unknown gap", "# expect: none\n# gap: R3\n", "", "", `the gap is "R3"`},
		{"nothing expected and the gap the second detection closed", "# expect: none\n# gap: R2\n", "", "", `the gap is "R2"`},
		{"nothing expected with a rule", noneVerdict + "# rule: R2\n", "", "",
			"nothing is expected and a severity or a rule is given"},
		{"an alert with the gap of an implant", alertVerdict + "# gap: implant\n", "", "",
			"an alert is expected and a gap is given"},
		{"nothing expected with a severity", noneVerdict + "# severity: low\n", "", "",
			"nothing is expected and a severity or a rule is given"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := replaced(t, sample(tt.verdict), tt.old, tt.replacement)
			_, err := parse(sampleFile, []byte(script))
			if err == nil {
				t.Fatalf("parse accepted:\n%s", script)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestTheFirstLineThatIsNotACommentEndsTheHeader(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"after an empty line", "\n# expect: none\n"},
		{"after a command", "true\n# expect: none\n# mode: reverse-udp\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := "#!/bin/sh\n" +
				"# @file " + sampleFile + "\n" +
				"# @brief Sh is started on a connection.\n" +
				"# @author Santiago Caicedo\n" +
				"# source: a made up example\n" +
				"# mode: bind-tcp\n" +
				"# needs: sh\n" +
				alertVerdict +
				tt.body
			got, err := parse(sampleFile, []byte(script))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !got.Alert || got.Mode != BindTCP {
				t.Errorf("alert, mode = %v, %q; want true, %q", got.Alert, got.Mode, BindTCP)
			}
		})
	}
}

func TestAVerdictBelowTheHeaderIsNotRead(t *testing.T) {
	script := sample("") + "# expect: none\n# gap: moments\n"

	_, err := parse(sampleFile, []byte(script))
	if err == nil || !strings.Contains(err.Error(), `expect is ""`) {
		t.Errorf("error = %v, want the verdict to be missing", err)
	}
}

func TestEmptyCommentLinesInsideTheHeaderAreSkipped(t *testing.T) {
	script := replaced(t, sample(alertVerdict), "# source:", "#\n#   \n# source:")

	got, err := parse(sampleFile, []byte(script))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.Source != "a made up example" || !got.Alert {
		t.Errorf("source, alert = %q, %v; want the fields below the empty lines", got.Source, got.Alert)
	}
}

// file returns a file of a made up file system holding the sample technique
// under the given name.
func file(t *testing.T, name string) *fstest.MapFile {
	t.Helper()
	return &fstest.MapFile{Data: []byte(replaced(t, sample(alertVerdict), sampleFile, name))}
}

func TestOnlyTheScriptsOfTheDirectoryAreLoadedInTheOrderOfTheirNames(t *testing.T) {
	fsys := fstest.MapFS{
		"shells/zeta.sh":         file(t, "zeta.sh"),
		"shells/alpha.sh":        file(t, "alpha.sh"),
		"shells/mid.sh":          file(t, "mid.sh"),
		"shells/notes.md":        {Data: []byte("not a script")},
		"shells/alpha.sh.orig":   {Data: []byte("not a script")},
		"shells/deeper/inner.sh": {Data: []byte("not read")},
		"r2/other.sh":            {Data: []byte("not read")},
		"outside.sh":             {Data: []byte("not read")},
	}

	list, err := load(fsys)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	names := make([]string, 0, len(list))
	for i := range list {
		names = append(names, list[i].Name)
	}
	if want := []string{"alpha", "mid", "zeta"}; !slices.Equal(names, want) {
		t.Errorf("names = %v, want %v", names, want)
	}
}

func TestAnErrorOfLoadingNamesTheFile(t *testing.T) {
	fsys := fstest.MapFS{
		"shells/good.sh":   file(t, "good.sh"),
		"shells/broken.sh": {Data: []byte("#!/bin/bash\n")},
	}

	list, err := load(fsys)
	if err == nil {
		t.Fatalf("load accepted a broken script: %+v", list)
	}
	if !strings.HasPrefix(err.Error(), "shells/broken.sh: ") {
		t.Errorf("error = %q, want it to start with the file", err)
	}
	if list != nil {
		t.Errorf("list = %+v, want none with an error", list)
	}
}

func TestADirectoryWithNoScriptsGivesAnEmptyList(t *testing.T) {
	list, err := load(fstest.MapFS{"shells/notes.md": {}})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("list = %+v, want it empty", list)
	}
}

// tableHeader is the two rows every table starts with.
const tableHeader = "| Technique | What it does | Taken from | Reached by | Expected |\n" +
	"| --- | --- | --- | --- | --- |\n"

func TestTheTableOfNothingIsOnlyItsHeader(t *testing.T) {
	if got := Table(nil); got != tableHeader {
		t.Errorf("Table(nil) = %q, want %q", got, tableHeader)
	}
}

func TestTheTableHasARowForEachTechniqueInWords(t *testing.T) {
	list := []Technique{
		{Name: "one", Brief: "First.", Source: "here", Mode: ReverseTCP, Alert: true, Rule: RuleDirect, Severity: "critical"},
		{Name: "two", Brief: "Second.", Source: "there", Mode: ReverseTCP6, Alert: true, Rule: RuleDirect, Severity: "low"},
		{Name: "three", Brief: "Third.", Source: "a book", Mode: ReverseUDP, Alert: true, Rule: RuleRelayed, Severity: "high"},
		{Name: "four", Brief: "Fourth.", Source: "a talk", Mode: BindTCP, Gap: GapMoments},
		{Name: "five", Brief: "Fifth.", Source: "a tool", Mode: ReverseTCP, Gap: GapImplant},
		{
			Name: "six", Brief: "Sixth.", Source: "a page", Mode: ReverseTCP, Alert: true, Rule: RuleDirect, Also: RuleNameless,
			Severity: "high",
		},
	}
	want := tableHeader +
		"| [`one`](../test/corpus/shells/one.sh) | First. | here | connecting out, TCP | alert, critical, by R1 |\n" +
		"| [`two`](../test/corpus/shells/two.sh) | Second. | there | connecting out, TCP over IPv6 | alert, low, by R1 |\n" +
		"| [`three`](../test/corpus/shells/three.sh) | Third. | a book | sending out, UDP | alert, high, by R2 |\n" +
		"| [`four`](../test/corpus/shells/four.sh) | Fourth. | a talk | listening, TCP | none (nothing is started) |\n" +
		"| [`five`](../test/corpus/shells/five.sh) | Fifth. | a tool | connecting out, TCP | none (no shell) |\n" +
		"| [`six`](../test/corpus/shells/six.sh) | Sixth. | a page | connecting out, TCP | alert, high, by R1 and X1 |\n"

	if got := Table(list); got != want {
		t.Errorf("Table =\n%s\nwant\n%s", got, want)
	}
}

// corpusOfTheProject loads the real corpus.
func corpusOfTheProject(t *testing.T) []Technique {
	t.Helper()
	list, err := All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	return list
}

func TestTheCorpusHasAtLeastTwentyTechniquesThatExpectAnAlert(t *testing.T) {
	list := corpusOfTheProject(t)
	alerts := 0
	for i := range list {
		if list[i].Alert {
			alerts++
		}
	}
	if alerts < 20 {
		t.Errorf("%d techniques expect an alert; the goal of the project is at least 20", alerts)
	}
}

func TestTheNamesOfTheCorpusAreUniqueWordsSeparatedByHyphens(t *testing.T) {
	list := corpusOfTheProject(t)
	shape := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for i := range list {
		name := list[i].Name
		if !shape.MatchString(name) {
			t.Errorf("%q is not lower-case words separated by hyphens", name)
		}
		if seen[name] {
			t.Errorf("%q names two techniques", name)
		}
		seen[name] = true
	}
}

func TestEveryTechniqueThatExpectsNothingSaysWhyWithAKnownGap(t *testing.T) {
	list := corpusOfTheProject(t)
	for i := range list {
		technique := &list[i]
		if !technique.Alert && gaps[technique.Gap] == "" {
			t.Errorf("%s: gap = %q, which is not one of the known ones", technique.Name, technique.Gap)
		}
	}
}

// bodyWords returns the words of a script below its header. A hyphen is part
// of a word, as it is in the name of a program.
func bodyWords(script []byte) []string {
	lines := bytes.Split(script, []byte("\n"))
	start := 0
	for start < len(lines) && bytes.HasPrefix(lines[start], []byte("#")) {
		start++
	}
	body := string(bytes.Join(lines[start:], []byte("\n")))
	return strings.FieldsFunc(body, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_'
	})
}

func TestEveryProgramATechniqueNeedsAppearsInItsScript(t *testing.T) {
	list := corpusOfTheProject(t)
	for i := range list {
		technique := &list[i]
		words := bodyWords(technique.Script)
		for _, program := range technique.Needs {
			if !slices.Contains(words, program) {
				t.Errorf("%s needs %q, which its script never names", technique.Name, program)
			}
		}
	}
}

// scriptsOnDisk returns the paths of the scripts as they are in the tree, one
// for each technique of the corpus.
func scriptsOnDisk(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(directory, "*.sh"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if want := len(corpusOfTheProject(t)); len(files) != want || want == 0 {
		t.Fatalf("%d scripts on disk, %d in the corpus", len(files), want)
	}
	return files
}

func TestEveryScriptIsExecutable(t *testing.T) {
	for _, script := range scriptsOnDisk(t) {
		info, err := os.Stat(script)
		if err != nil {
			t.Errorf("stat: %v", err)
			continue
		}
		if info.Mode().Perm()&0o100 == 0 {
			t.Errorf("%s: mode %v, want it executable by its owner", script, info.Mode())
		}
	}
}

func TestEveryScriptIsValidShell(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("there is no sh to check the syntax with: %v", err)
	}
	for _, script := range scriptsOnDisk(t) {
		if out, err := exec.Command(shell, "-n", script).CombinedOutput(); err != nil {
			t.Errorf("sh -n %s: %v\n%s", script, err, out)
		}
	}
}
