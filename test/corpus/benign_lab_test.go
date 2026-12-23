//go:build linux && amd64

/*
 * @file benign_lab_test.go
 * @brief Runs the benign suite next to the sensor: every scenario must raise nothing, except for the programs
 *        a scenario declares as handed a connection by design, which must be silenced by an exception.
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
		highest = max(highest, p.alerts[i].Severity)
		if name := p.alerts[i].Process.Comm; !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return fmt.Sprintf("alert, %s, about `%s`", highest, strings.Join(names, "`, `"))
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
	id, program, executable, below string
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
	for i := range list {
		sc := &list[i]
		if !ran[sc.Name] {
			continue
		}
		for _, program := range sc.Excepted {
			if seen[program] {
				continue
			}
			seen[program] = true
			executable, ok := programs[program]
			if !ok {
				t.Errorf("%s says %s is handed a connection, and the sensor never saw it executed", sc.Name, program)
				continue
			}
			below, ok := find(sc.Below)
			if !ok {
				t.Errorf("%s: %s is not installed", sc.Name, sc.Below)
				continue
			}
			needed = append(needed, exception{id: program, program: program, executable: executable, below: below})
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
		fmt.Fprintf(&b, "  - id: %s\n    rule: R1\n    reason: %s is started below %s with the connection as its standard input, by design\n",
			e.id, e.program, filepath.Base(e.below))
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
// programs that are handed a connection by design, and then the alerts must
// be about those and nothing else. The second time the sensor has an
// exception for each of those programs, and nothing at all may be raised.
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
					if a := &p.alerts[i]; !slices.Contains(sc.Excepted, a.Process.Comm) {
						t.Errorf("an alert about %s, which the scenario does not declare: %s, %v", a.Process.Comm, a.Severity, a.Reasons)
					}
				}
				if len(sc.Excepted) > 0 && len(p.alerts) == 0 && p.worked {
					t.Errorf("the scenario declares %v as handed a connection, and nothing was raised", sc.Excepted)
				}
			})
		}
		needed, loaded = l.exceptionsFor(t, list, ran)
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
					t.Errorf("an alert about %s in spite of the exceptions: %s, %v", a.Process.Comm, a.Severity, a.Reasons)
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
	b.WriteString("\n| Exception | Program | Below | Times it applied |\n| --- | --- | --- | --- |\n")
	for _, e := range needed {
		var count uint64
		for _, hit := range hits {
			if hit.ID == e.id {
				count = hit.Count
			}
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %d |\n", e.id, e.executable, e.below, count)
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
		if a := &p.alerts[i]; !slices.Contains(sc.Excepted, a.Process.Comm) {
			t.Errorf("an alert about %s, want one about %v", a.Process.Comm, sc.Excepted)
		}
	}
}
