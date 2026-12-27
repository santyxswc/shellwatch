/*
 * @file loads.go
 * @brief Loads the loads: one script for each way of putting code into the running kernel, a module or a BPF program, by an intruder or by the system itself.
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

// loads holds the scripts. Like the techniques, they travel inside the test
// binary.
//
//go:embed loads/*.sh
var loads embed.FS

// loadsDirectory is where the scripts are.
const loadsDirectory = "loads"

// RuleModule is the foreign module: one that is not the kernel's own, or that
// did not come from where its modules are kept.
const RuleModule = "K1"

// RuleProgram is the kernel program: a BPF program that can see or change the
// whole machine.
const RuleProgram = "K2"

// loadRules are the rules that look at code put into the kernel, with the
// severities that each one can have.
var loadRules = map[string][]string{
	RuleModule:  {"low", "medium", "high"},
	RuleProgram: {"medium", "high"},
}

// The reasons a load may give for raising nothing.
const (
	// QuietOrdinary is a load that a system makes by itself, and that is not
	// a finding.
	QuietOrdinary = "ordinary"
	// QuietClassic is a filter of the old kind, which a socket is given with
	// setsockopt. It is no load of a BPF program.
	QuietClassic = "classic"
	// QuietNarrow is a program of a type that sees only what belongs to
	// whoever attaches it, attached to something that sees more.
	QuietNarrow = "narrow"
)

// loadQuiet says each of those reasons in words. The first one is no gap.
var loadQuiet = map[string]string{
	QuietOrdinary: "what a system does by itself",
	QuietClassic:  "missed, a classic filter is not loaded as a program",
	QuietNarrow:   "missed, the type of the program is one that sees only its own",
}

// Load is one script that puts code into the running kernel. The lab runs it
// as root, with two arguments. The first is the file of a small module that
// was not built with the kernel, in a directory of root. The second is a
// directory laid out as the one of the modules of the running kernel, of root
// as well: the same module is in it under extra, and one that says it was
// built with the kernel under kernel. The script has to print the word loaded
// once the kernel has taken what it gave it.
type Load struct {
	// Name is the file name without its extension.
	Name string
	// Script is the content of the file.
	Script []byte
	// Brief says what it does, and Source what it stands for.
	Brief, Source string
	// Needs are the programs the script uses.
	Needs []string
	// Alert is whether the sensor is expected to raise an alert, Rule the
	// detection expected to raise it and Severity how severe it is.
	Alert    bool
	Rule     string
	Severity string
	// Quiet is why nothing is expected, when nothing is.
	Quiet string
}

// Expected is the verdict the load declares, as the lab reports one.
func (l *Load) Expected() string {
	if l.Alert {
		return "alert, " + l.Severity
	}
	return "none"
}

// Missed reports whether the load is something an intruder does that the
// sensor is expected to say nothing about.
func (l *Load) Missed() bool {
	return !l.Alert && l.Quiet != QuietOrdinary
}

// Loads returns the loads, in the order of their names.
func Loads() ([]Load, error) {
	return loadLoads(loads)
}

// loadLoads reads every script of the directory of the loads.
func loadLoads(fsys fs.FS) ([]Load, error) {
	names, err := fs.Glob(fsys, path.Join(loadsDirectory, "*.sh"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	list := make([]Load, 0, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		file := path.Base(name)
		l := Load{Name: strings.TrimSuffix(file, ".sh"), Script: data}
		fields, err := header(data)
		if err == nil {
			err = l.fill(file, fields)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		list = append(list, l)
	}
	return list, nil
}

// fill sets the fields of a load from its header and checks them. A field it
// does not know is refused, as in the techniques.
func (l *Load) fill(file string, fields map[string]string) error {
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
	l.Brief, l.Source, l.Needs = take("@brief"), take("source"), strings.Fields(take("needs"))
	expect := take("expect")
	l.Alert, l.Rule, l.Severity, l.Quiet = expect == "alert", take("rule"), take("severity"), take("quiet")
	for key := range fields {
		return fmt.Errorf("%q is not a field of a load", key)
	}

	switch {
	case l.Brief == "" || !strings.HasSuffix(l.Brief, "."):
		return errors.New("@brief must be a sentence")
	case strings.Contains(l.Brief+l.Source, "|"):
		// They go into a table of the documentation.
		return errors.New("@brief and source must not contain a vertical bar")
	case l.Source == "":
		return errors.New("source is empty")
	case len(l.Needs) == 0:
		return errors.New("needs is empty")
	case expect != "alert" && expect != "none":
		return fmt.Errorf("expect says %q, want alert or none", expect)
	case l.Alert && loadRules[l.Rule] == nil:
		return fmt.Errorf("%q is not a rule about code in the kernel", l.Rule)
	case l.Alert && !slices.Contains(loadRules[l.Rule], l.Severity):
		return fmt.Errorf("severity says %q, and %s has none like that", l.Severity, l.Rule)
	case l.Alert && l.Quiet != "":
		return errors.New("an alert is expected and there is a reason for none")
	case !l.Alert && l.Rule+l.Severity != "":
		return errors.New("nothing is expected and there is a rule or a severity")
	case !l.Alert && loadQuiet[l.Quiet] == "":
		return fmt.Errorf("%q is not a reason for raising nothing", l.Quiet)
	}
	return nil
}

// LoadTable returns the table of the loads for the documentation.
func LoadTable(list []Load) string {
	var b strings.Builder
	b.WriteString("| Load | What it does | What it stands for | Expected |\n| --- | --- | --- | --- |\n")
	for i := range list {
		l := &list[i]
		expected := l.Expected() + ", by " + l.Rule
		if !l.Alert {
			expected = "none: " + loadQuiet[l.Quiet]
		}
		fmt.Fprintf(&b, "| [`%s`](../test/corpus/%s/%s.sh) | %s | %s | %s |\n", l.Name, loadsDirectory, l.Name, l.Brief, l.Source, expected)
	}
	return b.String()
}
