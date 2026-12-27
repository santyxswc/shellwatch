/*
 * @file benign.go
 * @brief Reads the benign suite: one script per scenario of ordinary work, each saying in its header which of
 *        the programs it starts are handed a connection, or drive a shell from one, by design.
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

// benign holds the scenarios and what they share. Like the techniques, they
// travel inside the test binary.
//
//go:embed benign/*.sh benign/lib/*.sh
var benign embed.FS

// Where the scenarios are, and where what they share is, below that.
const (
	benignDirectory  = "benign"
	libraryDirectory = "lib"
)

// Scenario is one script of the benign suite: something administrators,
// developers and build systems do every day. The sensor is expected to say
// nothing about it, except for what the scenario declares.
type Scenario struct {
	// Name is the file name without its extension.
	Name string
	// Script is the content of the file.
	Script []byte
	// Brief says what the scenario does.
	Brief string
	// Needs are the programs the script uses.
	Needs []string
	// Excepted are the programs the scenario starts that are handed a
	// connection as their standard descriptors by design, the way inetd
	// starts a service. The sensor raises an alert about them until an
	// exception names them, and then it must raise nothing. A scenario that
	// declares none must raise nothing as it is.
	Excepted []string
	// Relays are the programs the scenario starts that hold a connection and
	// drive a shell with what comes from it by design, the way sshd runs the
	// shell of a login. The sensor raises an alert about the shell until an
	// exception names the program, and then it must raise nothing.
	Relays []string
	// Copies are the programs the scenario starts that run a copy of
	// themselves which has no name in any directory, by design, the way a
	// container runtime does before it goes into a container. The sensor
	// raises a low alert about the copy until an exception names the program,
	// and then it must raise nothing.
	Copies []string
	// Below is the program those descend from, which an exception for them
	// names. It is set when Excepted, Relays or Copies is.
	Below string
}

// Scenarios returns the scenarios of the benign suite, in the order of their
// names.
func Scenarios() ([]Scenario, error) {
	return loadScenarios(benign)
}

// Library returns the files the scenarios share, by their path below the
// directory of the scenarios.
func Library() (map[string][]byte, error) {
	names, err := fs.Glob(benign, path.Join(benignDirectory, libraryDirectory, "*.sh"))
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(benign, name)
		if err != nil {
			return nil, err
		}
		files[path.Join(libraryDirectory, path.Base(name))] = data
	}
	return files, nil
}

// loadScenarios reads every script of the directory of the scenarios.
func loadScenarios(fsys fs.FS) ([]Scenario, error) {
	names, err := fs.Glob(fsys, path.Join(benignDirectory, "*.sh"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	list := make([]Scenario, 0, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		file := path.Base(name)
		s := Scenario{Name: strings.TrimSuffix(file, ".sh"), Script: data}
		fields, err := header(data)
		if err == nil {
			err = s.fill(file, fields)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		list = append(list, s)
	}
	return list, nil
}

// fill sets the fields of a scenario from its header and checks them. Like
// the reader of the techniques it refuses a field it does not know.
func (s *Scenario) fill(file string, fields map[string]string) error {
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
	s.Brief = take("@brief")
	s.Needs = strings.Fields(take("needs"))
	s.Excepted, s.Relays, s.Below = strings.Fields(take("excepted")), strings.Fields(take("relays")), take("below")
	s.Copies = strings.Fields(take("copies"))
	declared := len(s.Excepted) + len(s.Relays) + len(s.Copies)
	for key := range fields {
		return fmt.Errorf("%q is not a field of a scenario", key)
	}

	switch {
	case s.Brief == "" || !strings.HasSuffix(s.Brief, "."):
		return errors.New("@brief must be a sentence")
	case strings.Contains(s.Brief, "|"):
		// It goes into a table of the documentation.
		return errors.New("@brief must not contain a vertical bar")
	case len(s.Needs) == 0:
		return errors.New("needs is empty")
	case declared > 0 && s.Below == "":
		return errors.New("excepted, relays or copies is given and below is not: say which program they descend from")
	case declared == 0 && s.Below != "":
		return errors.New("below is given and none of excepted, relays and copies is")
	case len(strings.Fields(s.Below)) > 1:
		return errors.New("below names more than one program")
	}
	// The names go into a table of the documentation and into a file of
	// exceptions, and are looked up in the search path.
	for _, program := range slices.Concat(s.Excepted, s.Relays, s.Copies, strings.Fields(s.Below)) {
		if !isProgram(program) {
			return fmt.Errorf("%q is not the name of a program", program)
		}
	}
	return nil
}

// isProgram reports whether a word can be the name of a program: letters,
// digits and the few signs such names have, and no path.
func isProgram(word string) bool {
	if word == "" || word == "." || word == ".." {
		return false
	}
	for _, r := range word {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._+-", r):
		default:
			return false
		}
	}
	return true
}

// ScenarioTable returns the benign suite as a Markdown table, for the
// documentation.
func ScenarioTable(list []Scenario) string {
	var b strings.Builder
	b.WriteString("| Scenario | What it does | Handed a connection by design | Drives a shell by design | Runs a copy of itself by design |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	declared := func(programs []string, below string) string {
		if len(programs) == 0 {
			return "nothing"
		}
		return "`" + strings.Join(programs, "`, `") + "`, below `" + below + "`"
	}
	for i := range list {
		s := &list[i]
		fmt.Fprintf(&b, "| [`%s`](../test/corpus/benign/%s.sh) | %s | %s | %s | %s |\n",
			s.Name, s.Name, s.Brief, declared(s.Excepted, s.Below), declared(s.Relays, s.Below), declared(s.Copies, s.Below))
	}
	return b.String()
}
