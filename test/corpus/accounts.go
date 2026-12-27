/*
 * @file accounts.go
 * @brief Loads the edits: one script for each way of changing the files that say who may log in and who may become
 *        root, by an intruder or by the tools of the system.
 * @author Santiago Caicedo
 */

package corpus

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
)

// accounts holds the scripts. Like the techniques, they travel inside the
// test binary.
//
//go:embed accounts/*.sh
var accounts embed.FS

// accountsDirectory is where the scripts are.
const accountsDirectory = "accounts"

// RuleAccount is the account change: a file that says who may log in or who
// may become root was changed.
const RuleAccount = "A1"

// accountSeverities are the severities that the rule can have by itself.
var accountSeverities = []string{"low", "medium", "high"}

// The reasons an edit may give for raising nothing.
const (
	// QuietTool is a change that the tools of a system make, the way they
	// make it, and that is not a finding.
	QuietTool = "ordinary"
	// QuietAsTheTools is a change by an intruder that is made exactly as the
	// tools of the system make it: by root, with a program of root, under
	// the lock.
	QuietAsTheTools = "as-the-tools"
	// QuietOtherFile is a change to a file that also decides who gets in,
	// and that the rule does not look at.
	QuietOtherFile = "other-file"
)

// accountQuiet says each of those reasons in words. The first one is no gap.
var accountQuiet = map[string]string{
	QuietTool:       "what the tools of a system do",
	QuietAsTheTools: "missed, it is done the way the tools of the system do it",
	QuietOtherFile:  "missed, the file is not one that the rule looks at",
}

// FromConnection is the value of from for an edit whose shell has a
// connection as its standard input and output.
const FromConnection = "connection"

// Edit is one script that changes the files of the accounts. The lab runs it
// as root inside a tree of directories that stands for the machine: the /etc
// that the script sees is the one of the tree, with files that nobody logs in
// with, and the programs are those of the machine. The script has to print
// the word changed once the file says what it wanted.
type Edit struct {
	// Name is the file name without its extension.
	Name string
	// Script is the content of the file.
	Script []byte
	// Brief says what it does, and Source what it stands for.
	Brief, Source string
	// Needs are the programs the script uses.
	Needs []string
	// From is FromConnection when the shell that runs the script has a
	// connection as its standard input and output, and empty otherwise.
	From string
	// Alert is whether the sensor is expected to raise an alert by the rule
	// of the accounts, and Severity how severe the rule finds the change.
	Alert    bool
	Severity string
	// Quiet is why nothing is expected, when nothing is.
	Quiet string
}

// Expected is the verdict the edit declares, as the lab reports one.
func (e *Edit) Expected() string {
	if e.Alert {
		return "alert, " + e.Severity
	}
	return "none"
}

// Missed reports whether the edit is something an intruder does that the
// sensor is expected to say nothing about.
func (e *Edit) Missed() bool {
	return !e.Alert && e.Quiet != QuietTool
}

// Edits returns the edits, in the order of their names.
func Edits() ([]Edit, error) {
	return loadEdits(accounts)
}

// loadEdits reads every script of the directory of the edits.
func loadEdits(fsys fs.FS) ([]Edit, error) {
	names, err := fs.Glob(fsys, path.Join(accountsDirectory, "*.sh"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	list := make([]Edit, 0, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		file := path.Base(name)
		e := Edit{Name: strings.TrimSuffix(file, ".sh"), Script: data}
		fields, err := header(data)
		if err == nil {
			err = e.fill(file, fields)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		list = append(list, e)
	}
	return list, nil
}

// fill sets the fields of an edit from its header and checks them. A field it
// does not know is refused, as in the techniques.
func (e *Edit) fill(file string, fields map[string]string) error {
	take := func(key string) string {
		value := fields[key]
		delete(fields, key)
		return value
	}
	if got := take("@file"); got != file {
		return fmt.Errorf("@file says %q", got)
	}
	if take("@author") == "" {
		return errors.New("there is no @author")
	}
	e.Brief, e.Source, e.Needs, e.From = take("@brief"), take("source"), strings.Fields(take("needs")), take("from")
	expect, rule := take("expect"), take("rule")
	e.Alert, e.Severity, e.Quiet = expect == "alert", take("severity"), take("quiet")
	for key := range fields {
		return fmt.Errorf("%q is not a field of an edit", key)
	}

	switch {
	case e.Brief == "" || !strings.HasSuffix(e.Brief, "."):
		return errors.New("@brief must be a sentence")
	case strings.Contains(e.Brief+e.Source, "|"):
		// They go into a table of the documentation.
		return errors.New("@brief and source must not contain a vertical bar")
	case e.Source == "":
		return errors.New("source is empty")
	case len(e.Needs) == 0:
		return errors.New("needs is empty")
	case e.From != "" && e.From != FromConnection:
		return fmt.Errorf("from says %q, want %s or nothing", e.From, FromConnection)
	case expect != "alert" && expect != "none":
		return fmt.Errorf("expect says %q, want alert or none", expect)
	case e.Alert && rule != RuleAccount:
		return fmt.Errorf("%q is not the rule of the accounts", rule)
	case e.Alert && !slices.Contains(accountSeverities, e.Severity):
		return fmt.Errorf("severity says %q, and %s has none like that", e.Severity, RuleAccount)
	case e.Alert && e.Quiet != "":
		return errors.New("an alert is expected and there is a reason for none")
	case !e.Alert && rule+e.Severity != "":
		return errors.New("nothing is expected and there is a rule or a severity")
	case !e.Alert && accountQuiet[e.Quiet] == "":
		return fmt.Errorf("%q is not a reason for raising nothing", e.Quiet)
	}
	return nil
}

// EditTable returns the table of the edits for the documentation.
func EditTable(list []Edit) string {
	var b strings.Builder
	b.WriteString("| Edit | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n")
	for i := range list {
		e := &list[i]
		expected := e.Expected() + ", by " + RuleAccount
		if !e.Alert {
			expected = "none: " + accountQuiet[e.Quiet]
		}
		fmt.Fprintf(&b, "| [`%s`](../test/corpus/%s/%s.sh) | %s | %s | %s |\n", e.Name, accountsDirectory, e.Name, e.Brief, e.Source, expected)
	}
	return b.String()
}
