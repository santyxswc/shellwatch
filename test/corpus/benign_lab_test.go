//go:build linux && (amd64 || arm64)

/*
 * @file benign_lab_test.go
 * @brief Runs the benign suite next to the sensor: every scenario must raise nothing, except for the programs
 *        a scenario declares as handed a connection, or as driving a shell from one, by design, which must
 *        be silenced by an exception.
 * @author Santiago Caicedo
 */

package corpus

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/app/detect"
)

// benignReportEnv names a file to write the results of the benign suite to,
// as Markdown.
const benignReportEnv = "SHELLWATCH_BENIGN_REPORT"

// span is how long a scenario may take.
const span = 3 * time.Minute

// The search path the scenarios are given. It has the directories of system
// programs whoever runs the lab, because sshd lives there.
const benignPath = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"

// find returns the path of a program in the search path of the scenarios.
func find(program string) (string, bool) {
	for _, dir := range filepath.SplitList(benignPath) {
		file := filepath.Join(dir, program)
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return file, true
		}
	}
	return "", false
}

// played is what happened with one scenario in one pass.
type played struct {
	// skipped says why the scenario was not run, if it was not.
	skipped string
	// worked is whether the scenario did what it is for.
	worked bool
	// alerts are the alerts about the scenario or what it started.
	alerts []detect.Alert
}

// said puts what the sensor said about a scenario into a few words.
func (p *played) said() string {
	switch {
	case p.skipped != "":
		return "not run: " + p.skipped
	case !p.worked:
		return "the scenario did not work"
	case len(p.alerts) == 0:
		return "nothing"
	}
	var highest detect.Severity
	var names []string
	for i := range p.alerts {
		a := &p.alerts[i]
		highest = max(highest, a.Severity)
		if name := fmt.Sprintf("`%s` by %s", a.Process.Comm, a.Rule); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return fmt.Sprintf("alert, %s, about %s", highest, strings.Join(names, ", "))
}

// declared reports whether an alert is one the scenario says is by design:
// the first detection about a program that is handed a connection, the
// second about a shell that only declared programs drive, or a low one about
// a file with no name that is a copy of a declared program, asked for by it.
func declared(sc *Scenario, a *detect.Alert) bool {
	switch a.Rule {
	case detect.DirectShell:
		return slices.Contains(sc.Excepted, a.Process.Comm)
	case detect.RelayedShell:
		return len(a.Relays) > 0 && !slices.ContainsFunc(a.Relays, func(r detect.Relay) bool {
			return !slices.Contains(sc.Relays, r.Comm)
		})
	case detect.NamelessProgram:
		return a.Severity == detect.SeverityLow && a.Asker != nil && slices.Contains(sc.Copies, filepath.Base(a.Asker.ExePath))
	default:
		return false
	}
}

// by reports whether one of the alerts was raised by a rule.
func by(alerts []detect.Alert, rule detect.Rule) bool {
	return slices.ContainsFunc(alerts, func(a detect.Alert) bool { return a.Rule == rule })
}

// play runs one scenario and returns what the sensor said about it.
func (l *lab) play(t *testing.T, sc *Scenario) played {
	t.Helper()
	for _, tool := range sc.Needs {
		if _, ok := find(tool); !ok {
			return played{skipped: tool + " is not installed"}
		}
	}
	output, err := os.CreateTemp(t.TempDir(), "output-")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()

	l.settle(t)
	mark := l.mark()

	cmd := exec.Command("/bin/sh", filepath.Join(l.dir, sc.Name+".sh"))
	cmd.Dir = "/"
	// A clean environment, as the techniques get. The image is for the
	// scenarios that use containers; without one they say they cannot run.
	cmd.Env = []string{"PATH=" + benignPath, "HOME=" + l.home, "LANG=C", "BENIGN_IMAGE=" + l.image}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", sc.Name, err)
	}
	gone := make(chan error, 1)
	go func() { gone <- cmd.Wait() }()
	select {
	case err = <-gone:
	case <-time.After(span):
		err = errors.New("it did not end in time")
	}
	// Whatever the scenario left behind ends with it.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	l.settle(t)

	printed, _ := os.ReadFile(output.Name())
	const most = 600
	if len(printed) > most {
		printed = printed[len(printed)-most:]
	}
	said := strings.TrimSpace(string(printed))

	var p played
	var status *exec.ExitError
	switch {
	case err == nil:
		p.worked = true
	case errors.As(err, &status) && status.ExitCode() == notPossible:
		p.skipped = errNotPossible.Error()
		if said != "" {
			p.skipped += ": " + said
		}
		return p
	default:
		t.Errorf("the scenario did not work: %v\nit printed: %q", err, said)
	}
	for _, alert := range l.since(mark) {
		if descends(&alert, cmd.Process.Pid) {
			p.alerts = append(p.alerts, alert)
		}
	}
	return p
}

// exception is one exception the benign suite needs, as an operator would
// write it after seeing the alert.
type exception struct {
	id         string
	rule       detect.Rule
	program    string
	executable string
	below      string
}

// reason says why the exception is there, as its file must.
func (e *exception) reason() string {
	switch e.rule {
	case detect.NamelessProgram:
		return fmt.Sprintf("%s runs a copy of itself that has no name, below %s, by design", e.program, filepath.Base(e.below))
	case detect.RelayedShell:
		return fmt.Sprintf("%s holds the connection of a session and runs its shell, below %s, by design", e.program, filepath.Base(e.below))
	default:
	}
	return fmt.Sprintf("%s is started below %s with the connection as its standard input, by design", e.program, filepath.Base(e.below))
}

// exceptionsFor writes a file of exceptions for the programs the scenarios
// declare, and loads it the way the command does. The path of each program is
// the one the sensor saw it executed by.
func (l *lab) exceptionsFor(t *testing.T, list []Scenario, ran map[string]bool) ([]exception, *config.Exceptions) {
	t.Helper()
	l.mu.Lock()
	programs := make(map[string]string, len(l.programs))
	for name, file := range l.programs {
		programs[name] = file
	}
	l.mu.Unlock()

	var needed []exception
	seen := map[string]bool{}
	need := func(sc *Scenario, rule detect.Rule, id, program string) {
		if seen[id] {
			return
		}
		seen[id] = true
		executable, ok := programs[program]
		if !ok {
			t.Errorf("%s declares %s, and the sensor never saw it executed", sc.Name, program)
			return
		}
		below, ok := find(sc.Below)
		if !ok {
			t.Errorf("%s: %s is not installed", sc.Name, sc.Below)
			return
		}
		needed = append(needed, exception{id: id, rule: rule, program: program, executable: executable, below: below})
	}
	for i := range list {
		sc := &list[i]
		if !ran[sc.Name] {
			continue
		}
		for _, program := range sc.Excepted {
			need(sc, detect.DirectShell, program, program)
		}
		for _, program := range sc.Relays {
			need(sc, detect.RelayedShell, program+"-relay", program)
		}
		// For a file with no name the exception names the program that asked.
		for _, program := range sc.Copies {
			need(sc, detect.NamelessProgram, program+"-copy", program)
		}
	}
	sort.Slice(needed, func(i, j int) bool { return needed[i].id < needed[j].id })
	return needed, loadExceptions(t, needed, "")
}

// loadExceptions writes the exceptions to a file and loads it. A control
// group, when given, is added to every one of them.
func loadExceptions(t *testing.T, needed []exception, cgroup string) *config.Exceptions {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 1\nexceptions:\n")
	for _, e := range needed {
		fmt.Fprintf(&b, "  - id: %s\n    rule: %s\n    reason: %s\n", e.id, e.rule, e.reason())
		fmt.Fprintf(&b, "    executable: %s\n    descends_from: %s\n", e.executable, e.below)
		if cgroup != "" {
			fmt.Fprintf(&b, "    cgroup: %s\n", cgroup)
		}
	}
	file := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadExceptions(file, config.Options{})
	if err != nil {
		t.Fatalf("load the exceptions: %v\n%s", err, b.String())
	}
	if len(loaded.Skipped) > 0 {
		t.Fatalf("exceptions were left out: %+v\n%s", loaded.Skipped, b.String())
	}
	return loaded
}

// scenarioScripts returns the scripts of the scenarios and what they share,
// each under the path it is written to.
func scenarioScripts(t *testing.T, list []Scenario) map[string][]byte {
	t.Helper()
	scripts, err := Library()
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		scripts[list[i].Name+".sh"] = list[i].Script
	}
	return scripts
}

// TestScenarios is the benign suite. It runs twice. The first time the sensor
// has no exceptions: a scenario must raise nothing, unless it declares
// programs that are handed a connection, or that drive a shell from one, by
// design, and then the alerts must be about those and nothing else. The
// second time the sensor has an exception for each of those programs, and
// nothing at all may be raised.
func TestScenarios(t *testing.T) {
	requireKernel(t)
	list, err := Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	scripts := scenarioScripts(t, list)
	plain, excepted := make(map[string]played), make(map[string]played)
	ran := make(map[string]bool)
	var needed []exception
	var loaded *config.Exceptions

	t.Run("without exceptions", func(t *testing.T) {
		l := open(t, detect.Options{}, scripts)
		for i := range list {
			sc := &list[i]
			t.Run(sc.Name, func(t *testing.T) {
				p := l.play(t, sc)
				plain[sc.Name] = p
				if p.skipped != "" {
					t.Skip(p.skipped)
				}
				ran[sc.Name] = true
				for i := range p.alerts {
					if a := &p.alerts[i]; !declared(sc, a) {
						t.Errorf("an alert by %s about %s, which the scenario does not declare: %s, %v, relays %+v",
							a.Rule, a.Process.Comm, a.Severity, a.Reasons, a.Relays)
					}
				}
				if len(sc.Excepted) > 0 && !by(p.alerts, detect.DirectShell) && p.worked {
					t.Errorf("the scenario declares %v as handed a connection, and %s raised nothing", sc.Excepted, detect.DirectShell)
				}
				if len(sc.Relays) > 0 && !by(p.alerts, detect.RelayedShell) && p.worked {
					t.Errorf("the scenario declares %v as driving a shell, and %s raised nothing", sc.Relays, detect.RelayedShell)
				}
				if len(sc.Copies) > 0 && !by(p.alerts, detect.NamelessProgram) && p.worked {
					t.Errorf("the scenario declares %v as running a copy of itself, and %s raised nothing", sc.Copies, detect.NamelessProgram)
				}
			})
		}
		needed, loaded = l.exceptionsFor(t, list, ran)
		seen := l.counted()
		t.Logf("where the files were that were executed while the scenarios ran:\n\n%s", seen.String())
	})
	if loaded == nil {
		t.Fatal("there are no exceptions to go on with")
	}

	t.Run("with exceptions", func(t *testing.T) {
		l := open(t, detect.Options{Exceptions: loaded.Set}, scripts)
		for i := range list {
			sc := &list[i]
			t.Run(sc.Name, func(t *testing.T) {
				p := l.play(t, sc)
				excepted[sc.Name] = p
				if p.skipped != "" {
					t.Skip(p.skipped)
				}
				for i := range p.alerts {
					a := &p.alerts[i]
					t.Errorf("an alert by %s about %s in spite of the exceptions: %s, %v, relays %+v",
						a.Rule, a.Process.Comm, a.Severity, a.Reasons, a.Relays)
				}
			})
		}
		l.settle(t)
		l.mu.Lock()
		hits := loaded.Set.Hits()
		l.mu.Unlock()
		for _, hit := range hits {
			if hit.Count == 0 {
				t.Errorf("the exception %s never applied", hit.ID)
			}
		}
		reportScenarios(t, list, plain, excepted, needed, hits)
	})
}

// reportScenarios prints what happened with every scenario and, if asked,
// writes it to a file.
func reportScenarios(t *testing.T, list []Scenario, plain, excepted map[string]played, needed []exception, hits []detect.Hit) {
	t.Helper()
	var b strings.Builder
	b.WriteString("| Scenario | Without exceptions | With exceptions |\n| --- | --- | --- |\n")
	for i := range list {
		name := list[i].Name
		first, second := plain[name], excepted[name]
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", name, first.said(), second.said())
	}
	b.WriteString("\n| Exception | Rule | Program | Below | Times it applied |\n| --- | --- | --- | --- | --- |\n")
	for _, e := range needed {
		var count uint64
		for _, hit := range hits {
			if hit.ID == e.id {
				count = hit.Count
			}
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | `%s` | %d |\n", e.id, e.rule, e.executable, e.below, count)
	}
	t.Log("\n" + b.String())
	if path := os.Getenv(benignReportEnv); path != "" {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Errorf("write the report: %v", err)
		}
	}
}

// An exception that names only what a program descends from covers that
// program below any copy of its parent, and sshd can be started by anyone.
// Naming the control group of the service as well leaves out an sshd that
// somebody else started: this test starts one, which is what the scenario
// does, and expects the alert in spite of an exception for the service.
func TestExceptionForTheServiceDoesNotCoverAnotherSshd(t *testing.T) {
	requireKernel(t)
	list, err := Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(list, func(sc Scenario) bool { return sc.Name == "ssh-command" })
	if at < 0 {
		t.Fatal("there is no scenario ssh-command")
	}
	sc := &list[at]
	scripts := scenarioScripts(t, list)

	// The first run is to learn where this machine keeps the programs.
	var needed []exception
	t.Run("learn the programs", func(t *testing.T) {
		l := open(t, detect.Options{}, scripts)
		p := l.play(t, sc)
		if p.skipped != "" {
			t.Skip(p.skipped)
		}
		needed, _ = l.exceptionsFor(t, list, map[string]bool{sc.Name: true})
	})
	if len(needed) == 0 {
		t.Skip("the scenario could not be run here")
	}

	const service = "/system.slice/sshd.service"
	loaded := loadExceptions(t, needed, service)
	l := open(t, detect.Options{Exceptions: loaded.Set}, scripts)
	p := l.play(t, sc)
	if len(p.alerts) == 0 {
		t.Fatalf("an sshd that is not the service raised nothing with an exception for %s", service)
	}
	for i := range p.alerts {
		if a := &p.alerts[i]; !declared(sc, a) {
			t.Errorf("an alert by %s about %s, want one about %v", a.Rule, a.Process.Comm, sc.Excepted)
		}
	}
}
