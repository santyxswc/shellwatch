/*
 * @file accounts_test.go
 * @brief Tests of reading the edits: the headers it accepts and refuses, the table made from them and the scripts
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

// editFile is the file name the made up edit says it has.
const editFile = "sample-edit.sh"

// The verdicts a made up edit can end with.
const (
	editVerdict     = "# expect: alert\n# rule: A1\n# severity: medium\n"
	toolVerdict     = "# expect: none\n# quiet: ordinary\n"
	editBody        = "\necho x >> /etc/passwd && echo changed\n"
	editNeeds       = "# needs:  grep   sed \n"
	editSourceLine  = "# source: a made up intruder\n"
	editAuthorLine  = "# @author Santiago Caicedo\n"
	editBriefSuffix = "is changed."
)

// editScript returns a script with a valid header that ends with the given lines.
func editScript(verdict string) string {
	return "#!/bin/sh\n" +
		"# @file " + editFile + "\n" +
		"# @brief A file " + editBriefSuffix + "\n" +
		editAuthorLine +
		"#\n" +
		editSourceLine +
		editNeeds +
		verdict +
		editBody
}

// onlyEdit is a made up file system with that script alone.
func onlyEdit(script string) fstest.MapFS {
	return fstest.MapFS{"accounts/" + editFile: {Data: []byte(script)}}
}

func TestEveryFieldOfAnEditIsReadAsWritten(t *testing.T) {
	tests := []struct {
		name     string
		verdict  string
		want     Edit
		expected string
		missed   bool
	}{
		{name: "a change in place", verdict: editVerdict, want: Edit{Alert: true, Severity: "medium"}, expected: "alert, medium"},
		{
			name: "a change of little weight", verdict: "# expect: alert\n# rule: A1\n# severity: low\n",
			want: Edit{Alert: true, Severity: "low"}, expected: "alert, low",
		},
		{
			name: "a change through a connection", verdict: "# from: connection\n# expect: alert\n# rule: A1\n# severity: high\n",
			want: Edit{Alert: true, Severity: "high", From: FromConnection}, expected: "alert, high",
		},
		{name: "what a tool does", verdict: toolVerdict, want: Edit{Quiet: QuietTool}, expected: "none"},
		{name: "as the tools do it", verdict: "# expect: none\n# quiet: as-the-tools\n", want: Edit{Quiet: QuietAsTheTools}, expected: "none", missed: true},
		{name: "another file", verdict: "# expect: none\n# quiet: other-file\n", want: Edit{Quiet: QuietOtherFile}, expected: "none", missed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := editScript(tt.verdict)
			list, err := loadEdits(onlyEdit(script))
			if err != nil || len(list) != 1 {
				t.Fatalf("loadEdits: %d edits, %v", len(list), err)
			}
			want := tt.want
			want.Name, want.Script = "sample-edit", []byte(script)
			want.Brief, want.Source, want.Needs = "A file is changed.", "a made up intruder", []string{"grep", "sed"}
			if !reflect.DeepEqual(list[0], want) {
				t.Errorf("edit = %+v\nwant   %+v", list[0], want)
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

func TestAnEditHeaderThatIsWrongIsRefused(t *testing.T) {
	valid := editScript(editVerdict)
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{"another file name", replaced(t, valid, editFile, "other.sh"), `@file says "other.sh"`},
		{"no author", replaced(t, valid, editAuthorLine, ""), "there is no @author"},
		{"a brief that is no sentence", replaced(t, valid, editBriefSuffix, "is changed"), "@brief must be a sentence"},
		{"a bar in the source", replaced(t, valid, "made up", "made | up"), "must not contain a vertical bar"},
		{"no source", replaced(t, valid, editSourceLine, ""), "source is empty"},
		{"no needs", replaced(t, valid, editNeeds, ""), "needs is empty"},
		{"an unknown field", replaced(t, valid, "# expect:", "# through: sudo\n# expect:"), `"through" is not a field of an edit`},
		{"an unknown origin", replaced(t, valid, "# expect:", "# from: terminal\n# expect:"), `from says "terminal"`},
		{"an unknown verdict", replaced(t, valid, "expect: alert", "expect: maybe"), `expect says "maybe"`},
		{"a rule of something else", replaced(t, valid, "rule: A1", "rule: K1"), `"K1" is not the rule of the accounts`},
		{"a severity the rule never has", editScript("# expect: alert\n# rule: A1\n# severity: critical\n"), `severity says "critical", and A1 has none like that`},
		{"an alert with a reason for none", editScript(editVerdict + "# quiet: ordinary\n"), "an alert is expected and there is a reason for none"},
		{"nothing expected, with a rule", editScript("# expect: none\n# rule: A1\n# quiet: ordinary\n"), "nothing is expected and there is a rule or a severity"},
		{"nothing expected, with no reason", editScript("# expect: none\n"), `"" is not a reason for raising nothing`},
		{"nothing expected, with a reason nobody knows", editScript("# expect: none\n# quiet: lucky\n"), `"lucky" is not a reason for raising nothing`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := loadEdits(onlyEdit(tt.script))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("loadEdits = %+v, %v; want an error that says %q", list, err, tt.want)
			}
		})
	}
}

func TestOnlyTheScriptsOfTheEditsAreLoadedInTheOrderOfTheirNames(t *testing.T) {
	at := func(name string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(replaced(t, editScript(toolVerdict), editFile, name))}
	}
	fsys := fstest.MapFS{
		"accounts/b.sh":      at("b.sh"),
		"accounts/a.sh":      at("a.sh"),
		"accounts/notes.txt": {Data: []byte("not a script")},
		"other/c.sh":         at("c.sh"),
	}
	list, err := loadEdits(fsys)
	if err != nil {
		t.Fatalf("loadEdits: %v", err)
	}
	if len(list) != 2 || list[0].Name != "a" || list[1].Name != "b" {
		t.Errorf("edits = %+v, want a and b", list)
	}
	if list, err := loadEdits(fstest.MapFS{}); err != nil || len(list) != 0 {
		t.Errorf("an empty directory gives %+v, %v", list, err)
	}
}

func TestTheTableOfEditsSaysWhatIsExpectedOfEach(t *testing.T) {
	list := []Edit{
		{Name: "a", Brief: "Does a.", Source: "from a", Alert: true, Severity: "medium"},
		{Name: "b", Brief: "Does b.", Source: "from b", Quiet: QuietTool},
		{Name: "c", Brief: "Does c.", Source: "from c", Quiet: QuietAsTheTools},
		{Name: "d", Brief: "Does d.", Source: "from d", Quiet: QuietOtherFile},
	}
	want := "| Edit | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n" +
		"| [`a`](../test/corpus/accounts/a.sh) | Does a. | from a | alert, medium, by A1 |\n" +
		"| [`b`](../test/corpus/accounts/b.sh) | Does b. | from b | none: what the tools of a system do |\n" +
		"| [`c`](../test/corpus/accounts/c.sh) | Does c. | from c | none: missed, it is done the way the tools of the system do it |\n" +
		"| [`d`](../test/corpus/accounts/d.sh) | Does d. | from d | none: missed, the file is not one that the rule looks at |\n"
	if got := EditTable(list); got != want {
		t.Errorf("EditTable =\n%s\nwant\n%s", got, want)
	}
}

// editsOfTheProject returns the edits that are in the repository.
func editsOfTheProject(t *testing.T) []Edit {
	t.Helper()
	list, err := Edits()
	if err != nil {
		t.Fatalf("Edits: %v", err)
	}
	return list
}

func TestTheEditsTryEverySeverityAndEveryKindOfSilence(t *testing.T) {
	list := editsOfTheProject(t)
	seen := map[string]int{}
	for i := range list {
		e := &list[i]
		switch {
		case e.Alert:
			seen[e.Severity]++
		case e.Missed():
			seen["missed, "+e.Quiet]++
		default:
			seen["ordinary"]++
		}
		if e.From != "" {
			seen["from a "+e.From]++
		}
	}
	for _, want := range []string{"low", "medium", "high", "missed, as-the-tools", "missed, other-file", "ordinary", "from a connection"} {
		if seen[want] == 0 {
			t.Errorf("no edit expects %s: %v", want, seen)
		}
	}
}

func TestTheNamesOfTheEditsAreUniqueWordsSeparatedByHyphens(t *testing.T) {
	list := editsOfTheProject(t)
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

func TestEveryProgramAnEditNeedsAppearsInItsScript(t *testing.T) {
	list := editsOfTheProject(t)
	for i := range list {
		e := &list[i]
		words := bodyWords(e.Script)
		for _, program := range e.Needs {
			if !slices.Contains(words, program) {
				t.Errorf("%s needs %q, which its script never names", e.Name, program)
			}
		}
	}
}

func TestEveryEditSaysWhenItIsDoneAndNamesNoFileOutsideItsTree(t *testing.T) {
	list := editsOfTheProject(t)
	for i := range list {
		e := &list[i]
		if !strings.Contains(string(e.Script), "echo changed") {
			t.Errorf("%s never says that it is done", e.Name)
		}
		// The lab runs them with a tree as their root directory. Nothing in
		// a script may reach around that.
		for _, word := range []string{"chroot", "nsenter", "/proc/1/"} {
			if strings.Contains(string(e.Script), word) {
				t.Errorf("%s uses %s", e.Name, word)
			}
		}
	}
}

func TestEveryEditScriptIsExecutableAndValidShell(t *testing.T) {
	const shell = "/bin/sh"
	files, err := filepath.Glob(filepath.Join(accountsDirectory, "*.sh"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if want := len(editsOfTheProject(t)); len(files) != want || want == 0 {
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
