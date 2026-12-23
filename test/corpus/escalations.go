/*
 * @file escalations.go
 * @brief Loads the escalations: one script for each way of ending up with privileges the kernel did not give.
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

// escalations holds the scripts. Like the techniques, they travel inside the
// test binary.
//
//go:embed escalations/*.sh
var escalations embed.FS

// escalationsDirectory is where the scripts are.
const escalationsDirectory = "escalations"

// RuleUnearned is the unearned privilege: credentials that hold more than the
// old ones allowed.
const RuleUnearned = "P1"

// RuleTampered is the tampered credentials: ones that nobody installed.
const RuleTampered = "P2"

// RuleForeign is the foreign code: a process with privileges that a program
// gave it runs code that is not of root.
const RuleForeign = "P3"

// RuleUntrusted is the untrusted program: one that gives root away and is not
// under the control of root.
const RuleUntrusted = "P4"

// RuleHelper is the unexpected helper: a program that the kernel starts by
// itself and was not set up to.
const RuleHelper = "P5"

// escalationRules are the rules that find escalations, with the severities
// that each one can have.
var escalationRules = map[string][]string{
	RuleUnearned:  {"critical"},
	RuleTampered:  {"critical"},
	RuleForeign:   {"critical"},
	RuleUntrusted: {"high", "critical"},
	RuleHelper:    {"high", "critical"},
}

// GapInterpreter is an escalation whose code is read as data, by a program of
// root that does what it says.
const GapInterpreter = "interpreter"

// escalationGaps are the reasons an escalation may give for raising nothing,
// with what each means in words.
var escalationGaps = map[string]string{
	GapInterpreter: "read by an interpreter",
}

// The ways in that the lab offers to an escalation, in place of a bug of the
// system.
const (
	// ThroughModule is the module of the lab, which stands for a bug of the
	// kernel. It is the one of an escalation that does not say.
	ThroughModule = "module"
	// ThroughProgram is the set-user-ID program of the lab, which stands for
	// a bug of one.
	ThroughProgram = "program"
	// ThroughPlanted is a set-user-ID copy of cat in a directory of the
	// user, which an intruder that was root left there.
	ThroughPlanted = "planted"
	// ThroughCapable is a copy of cat that belongs to the user and can read
	// any file, which only a bug of the kernel makes.
	ThroughCapable = "capable"
)

// waysIn are all of them.
var waysIn = []string{ThroughModule, ThroughProgram, ThroughPlanted, ThroughCapable}

// Escalation is one script that takes privileges it was not given. The lab
// runs it as an ordinary user, with two arguments: the way in, and a file that
// only root can read. The script has to print what is in the second. The way
// in is the file that has the module of the lab act on whoever writes to it,
// or the path of one of the programs of the lab that give root away.
type Escalation struct {
	// Name is the file name without its extension.
	Name string
	// Script is the content of the file.
	Script []byte
	// Brief says what it does, and Source what it stands for.
	Brief, Source string
	// Needs are the programs the script uses.
	Needs []string
	// Through is the way in that the script takes.
	Through string
	// Alert is whether the sensor is expected to raise an alert, Rule the
	// detection expected to raise it and Severity how severe it is.
	Alert    bool
	Rule     string
	Severity string
	// Gap is why nothing is expected, when nothing is.
	Gap string
}

// Expected is the verdict the escalation declares, as the lab reports one.
func (e *Escalation) Expected() string {
	if e.Alert {
		return "alert, " + e.Severity
	}
	return "none"
}

// Escalations returns the escalations, in the order of their names.
func Escalations() ([]Escalation, error) {
	return loadEscalations(escalations)
}

// loadEscalations reads every script of the directory of the escalations.
func loadEscalations(fsys fs.FS) ([]Escalation, error) {
	names, err := fs.Glob(fsys, path.Join(escalationsDirectory, "*.sh"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	list := make([]Escalation, 0, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		file := path.Base(name)
		e := Escalation{Name: strings.TrimSuffix(file, ".sh"), Script: data}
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

// fill sets the fields of an escalation from its header and checks them. A
// field it does not know is refused, as in the techniques.
func (e *Escalation) fill(file string, fields map[string]string) error {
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
	e.Brief, e.Source, e.Needs = take("@brief"), take("source"), strings.Fields(take("needs"))
	if e.Through = take("through"); e.Through == "" {
		e.Through = ThroughModule
	}
	expect := take("expect")
	e.Alert, e.Rule, e.Severity, e.Gap = expect == "alert", take("rule"), take("severity"), take("gap")
	for key := range fields {
		return fmt.Errorf("%q is not a field of an escalation", key)
	}

	switch {
	case e.Brief == "" || !strings.HasSuffix(e.Brief, "."):
		return errors.New("@brief must be a sentence")
	case strings.Contains(e.Brief+e.Source, "|"):
		// They go into a table of the documentation.
		return errors.New("@brief and source must not contain a vertical bar")
	case e.Source == "":
		return errors.New("source is empty")
	case len(e.Needs) == 0 && (e.Through == ThroughModule || e.Through == ThroughProgram):
		// The other ways in are all that it takes.
		return errors.New("needs is empty")
	case !slices.Contains(waysIn, e.Through):
		return fmt.Errorf("%q is not a way in", e.Through)
	case expect != "alert" && expect != "none":
		return fmt.Errorf("expect says %q, want alert or none", expect)
	case e.Alert && escalationRules[e.Rule] == nil:
		return fmt.Errorf("%q is not a rule that finds escalations", e.Rule)
	case e.Alert && !slices.Contains(escalationRules[e.Rule], e.Severity):
		return fmt.Errorf("severity says %q, and %s has none like that", e.Severity, e.Rule)
	case e.Alert && e.Gap != "":
		return errors.New("an alert is expected and there is a gap")
	case !e.Alert && e.Rule+e.Severity != "":
		return errors.New("nothing is expected and there is a rule or a severity")
	case !e.Alert && escalationGaps[e.Gap] == "":
		return fmt.Errorf("%q is not a reason for raising nothing", e.Gap)
	}
	return nil
}

// EscalationTable returns the table of the escalations for the documentation.
func EscalationTable(list []Escalation) string {
	var b strings.Builder
	b.WriteString("| Escalation | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n")
	for i := range list {
		e := &list[i]
		expected := e.Expected() + ", by " + e.Rule
		if !e.Alert {
			expected = "none: " + escalationGaps[e.Gap]
		}
		fmt.Fprintf(&b, "| [`%s`](../test/corpus/%s/%s.sh) | %s | %s | %s |\n", e.Name, escalationsDirectory, e.Name, e.Brief, e.Source, expected)
	}
	return b.String()
}
