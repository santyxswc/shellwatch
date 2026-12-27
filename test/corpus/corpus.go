/*
 * @file corpus.go
 * @brief Reads the attack corpus: one script per technique, each saying in its header what it does and what
 *        the sensor is expected to answer.
 * @author Santiago Caicedo
 */

// Package corpus is the attack corpus of shellwatch: ways of getting a shell
// over the network, one per script, taken from what attackers actually use.
// Each script says in its header what the sensor is expected to answer, and
// the lab in this package runs them against the sensor and checks it.
//
// A technique the sensor is known to miss belongs here as much as one it
// catches. It is written down with the verdict "none" and the reason, so that
// what is missed is measured and stays measured.
package corpus

import (
	"bufio"
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
)

// scripts holds the techniques. They travel inside the test binary, so the lab
// does not depend on where it is run from.
//
//go:embed shells/*.sh
var scripts embed.FS

// Mode is how the other end reaches the shell of a technique.
type Mode string

// The modes of a technique.
const (
	// ReverseTCP connects out to a listener, over IPv4.
	ReverseTCP Mode = "reverse-tcp"
	// ReverseTCP6 is the same over IPv6.
	ReverseTCP6 Mode = "reverse-tcp6"
	// ReverseUDP sends datagrams to a waiting socket.
	ReverseUDP Mode = "reverse-udp"
	// BindTCP listens and waits to be connected to.
	BindTCP Mode = "bind-tcp"
)

// The detections a technique can be expected to be caught by, as the sensor
// names them.
const (
	// RuleDirect is the direct shell: the process itself has the connection
	// on its standard descriptors.
	RuleDirect = "R1"
	// RuleRelayed is the relayed shell: another process carries the bytes
	// between the connection and the shell.
	RuleRelayed = "R2"
	// RuleNameless is the nameless program: the file that runs had no name
	// in any directory when it was executed.
	RuleNameless = "X1"
)

// rules are the detections that a technique can name.
var rules = []string{RuleDirect, RuleRelayed, RuleNameless}

// Reasons why a technique is expected to raise nothing.
const (
	// GapMoments is a process that puts the connection on its own descriptors
	// and never starts or creates another: descriptors are read when a
	// process is created, when it runs a program and when the sensor starts.
	GapMoments = "moments"
	// GapImplant is no shell at all: a program reads commands from a socket
	// of its own and runs each one apart. It is outside what the sensor
	// looks for.
	GapImplant = "implant"
	// GapName is a relayed shell that is a copy of a shell under another
	// name: the second detection asks about programs named like a shell.
	GapName = "name"
	// GapArguments is a relayed shell whose command line gives it a program
	// to run, which then reads the commands itself: the second detection
	// asks about shells started to read what they run from standard input.
	GapArguments = "arguments"
	// GapChain is a relayed shell with two relays in a row, joined by a
	// socket of the machine: the second detection looks at who holds the
	// other end, and one step further only through pipes.
	GapChain = "chain"
)

// gaps are the reasons a technique may give, with what each means in words.
var gaps = map[string]string{
	GapMoments:   "nothing is started",
	GapImplant:   "no shell",
	GapName:      "a shell under another name",
	GapArguments: "a program on the command line",
	GapChain:     "two relays in a row",
}

// Technique is one script of the corpus.
type Technique struct {
	// Name is the file name without its extension.
	Name string
	// Script is the content of the file.
	Script []byte
	// Brief says what the technique does.
	Brief string
	// Source is where the technique comes from.
	Source string
	Mode   Mode
	// Needs are the programs the script uses.
	Needs []string
	// Builtin means the command the other end sends must be one the shell
	// runs by itself, without starting a program.
	Builtin bool
	// Alert is whether the sensor is expected to raise an alert, and Rule
	// the detection that is expected to raise it.
	Alert bool
	Rule  string
	// Also is a second detection that is expected to raise an alert about the
	// technique, in the same incident. It is empty when one is expected alone.
	Also string
	// Severity is the highest severity expected among the alerts.
	Severity string
	// Gap is why nothing is expected, when nothing is.
	Gap string
}

// Expected is the verdict the technique declares, as the lab reports one.
func (t *Technique) Expected() string {
	if t.Alert {
		return "alert, " + t.Severity
	}
	return "none"
}

// All returns the techniques of the corpus, in the order of their names.
func All() ([]Technique, error) {
	return load(scripts)
}

// directory is where the scripts are, in the repository and in whatever file
// system a test hands to load.
const directory = "shells"

// load reads every script of the directory.
func load(fsys fs.FS) ([]Technique, error) {
	names, err := fs.Glob(fsys, path.Join(directory, "*.sh"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	list := make([]Technique, 0, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		t, err := parse(path.Base(name), data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		list = append(list, t)
	}
	return list, nil
}

// parse reads the header of a technique. It is strict: a field it does not
// know is an error, so a misspelt expectation cannot turn into no expectation.
func parse(file string, data []byte) (Technique, error) {
	t := Technique{Name: strings.TrimSuffix(file, ".sh"), Script: data}
	fields, err := header(data)
	if err != nil {
		return t, err
	}
	return t, t.fill(file, fields)
}

// header reads the fields of the comment a script starts with: "@name value"
// as in every source file, and "name: value" for the rest. It is strict about
// their form, and leaves it to the caller to say which fields there are.
func header(data []byte) (map[string]string, error) {
	switch {
	case !bytes.HasPrefix(data, []byte("#!/bin/sh\n")):
		return nil, errors.New("the first line is not #!/bin/sh")
	case bytes.ContainsRune(data, '\r'):
		// The kernel would look for an interpreter named "sh\r".
		return nil, errors.New("the lines end with a carriage return")
	}
	fields := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if n == 1 {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			break
		}
		text := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		if text == "" {
			continue
		}
		key, value, ok := strings.Cut(text, " ")
		if !ok {
			return nil, fmt.Errorf("line %d has a name and no value", n)
		}
		// "@file NAME" as in every source file, "name: value" for the rest.
		if !strings.HasPrefix(key, "@") {
			if !strings.HasSuffix(key, ":") {
				return nil, fmt.Errorf("line %d: %q is not followed by a colon", n, key)
			}
			key = strings.TrimSuffix(key, ":")
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("line %d gives %q a second time", n, key)
		}
		fields[key] = strings.TrimSpace(value)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return fields, nil
}

// fill sets the fields of a technique from its header and checks them.
func (t *Technique) fill(file string, fields map[string]string) error {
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
	t.Brief, t.Source, t.Mode = take("@brief"), take("source"), Mode(take("mode"))
	t.Needs = strings.Fields(take("needs"))
	t.Severity, t.Gap, t.Rule, t.Also = take("severity"), take("gap"), take("rule"), take("also")
	command, expect := take("command"), take("expect")
	for key := range fields {
		return fmt.Errorf("%q is not a field of a technique", key)
	}

	switch {
	case t.Brief == "" || !strings.HasSuffix(t.Brief, "."):
		return errors.New("@brief must be a sentence")
	case t.Source == "":
		return errors.New("there is no source")
	case strings.Contains(t.Brief+t.Source, "|"):
		// Both go into a table of the documentation.
		return errors.New("@brief and source must not contain a vertical bar")
	case len(t.Needs) == 0:
		return errors.New("needs is empty")
	}
	switch t.Mode {
	case ReverseTCP, ReverseTCP6, ReverseUDP, BindTCP:
	default:
		return fmt.Errorf("there is no mode %q", t.Mode)
	}
	switch command {
	case "":
	case "builtin":
		t.Builtin = true
	default:
		return fmt.Errorf("there is no command %q", command)
	}
	switch expect {
	case "alert":
		t.Alert = true
		switch t.Severity {
		case "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("there is no severity %q", t.Severity)
		}
		if !slices.Contains(rules, t.Rule) {
			return fmt.Errorf("an alert is expected and the rule is %q: say which with one of %s", t.Rule, strings.Join(rules, ", "))
		}
		if t.Also != "" && (t.Also == t.Rule || !slices.Contains(rules, t.Also)) {
			return fmt.Errorf("also is %q: it names another one of %s", t.Also, strings.Join(rules, ", "))
		}
		if t.Gap != "" {
			return errors.New("an alert is expected and a gap is given")
		}
	case "none":
		if gaps[t.Gap] == "" {
			return fmt.Errorf("nothing is expected and the gap is %q: say why with one of %s", t.Gap, strings.Join(slices.Sorted(maps.Keys(gaps)), ", "))
		}
		if t.Severity != "" || t.Rule != "" || t.Also != "" {
			return errors.New("nothing is expected and a severity or a rule is given")
		}
	default:
		return fmt.Errorf("expect is %q, want alert or none", expect)
	}
	return nil
}

// Table returns the corpus as a Markdown table, for the documentation.
func Table(list []Technique) string {
	var b strings.Builder
	b.WriteString("| Technique | What it does | Taken from | Reached by | Expected |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for i := range list {
		t := &list[i]
		expected := t.Expected()
		switch {
		case t.Alert && t.Also != "":
			expected += ", by " + t.Rule + " and " + t.Also
		case t.Alert:
			expected += ", by " + t.Rule
		default:
			expected += " (" + gapName(t.Gap) + ")"
		}
		fmt.Fprintf(&b, "| [`%s`](../test/corpus/shells/%s.sh) | %s | %s | %s | %s |\n",
			t.Name, t.Name, t.Brief, t.Source, modeName(t.Mode), expected)
	}
	return b.String()
}

// gapName says in words why a technique is expected to raise nothing.
func gapName(gap string) string {
	return gaps[gap]
}

// modeName says in words how the other end reaches the shell.
func modeName(m Mode) string {
	switch m {
	case ReverseTCP6:
		return "connecting out, TCP over IPv6"
	case ReverseUDP:
		return "sending out, UDP"
	case BindTCP:
		return "listening, TCP"
	default:
		return "connecting out, TCP"
	}
}
