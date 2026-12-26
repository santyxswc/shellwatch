/*
 * @file cli_test.go
 * @brief Tests of the command line: exit codes, replay of a real recording and the live commands over a fake
 *        kernel source.
 * @author Santiago Caicedo
 */

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/adapters/ebpfsource"
	"github.com/santyxswc/shellwatch/internal/adapters/ecs"
	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

const (
	replayFile      = "../../test/replays/lifecycle-basic.jsonl"
	replayOutput    = "../../test/replays/lifecycle-basic.txt"
	replayOutputAll = "../../test/replays/lifecycle-basic.all.txt"
	// replayOutputExec is the output with the executions and the losses.
	replayOutputExec = "../../test/replays/lifecycle-basic.exec.txt"

	shellFile       = "../../test/replays/direct-shell.jsonl"
	shellOutput     = "../../test/replays/direct-shell.txt"
	shellOutputExec = "../../test/replays/direct-shell.exec.txt"

	// relayFile is a recording of a shell fed from a named pipe while nc
	// carries what it reads and writes, and relayOutputHoldings its output
	// with the answers the kernel gave about who held what.
	relayFile           = "../../test/replays/relayed-shell.jsonl"
	relayOutput         = "../../test/replays/relayed-shell.txt"
	relayOutputHoldings = "../../test/replays/relayed-shell.holdings.txt"

	// The same two recordings as alerts for other tools.
	shellOutputECS  = "../../test/replays/direct-shell.ecs.jsonl"
	relayOutputECS  = "../../test/replays/relayed-shell.ecs.jsonl"
	shellOutputOCSF = "../../test/replays/direct-shell.ocsf.jsonl"
	relayOutputOCSF = "../../test/replays/relayed-shell.ocsf.jsonl"
)

// fakeLive is a kernel source that yields its events and then fails with end.
type fakeLive struct {
	events  []domain.Event
	end     error
	lost    map[domain.Kind]uint64
	lostErr error
	closed  bool
	// asked are the questions the command passed on.
	asked []domain.Question
	// calls is what the command did with the source and with who started it,
	// in order. giveUp and ready are what those two answer.
	calls         []string
	giveUp, ready error
	// onGiveUp is run when the privileges are given up.
	onGiveUp func()
}

func (f *fakeLive) GiveUpPrivileges() error {
	f.calls = append(f.calls, "give up")
	if f.onGiveUp != nil {
		f.onGiveUp()
	}
	return f.giveUp
}

func (f *fakeLive) Metrics() (app.SourceMetrics, error) {
	return app.SourceMetrics{Lost: f.lost}, f.lostErr
}
func (f *fakeLive) Ask(q domain.Question) { f.asked = append(f.asked, q) }

func (f *fakeLive) Next(context.Context) (domain.Event, error) {
	f.calls = append(f.calls, "next")
	if len(f.events) == 0 {
		return domain.Event{}, f.end
	}
	ev := f.events[0]
	f.events = f.events[1:]
	return ev, nil
}

func (f *fakeLive) Close() error {
	f.closed = true
	return nil
}

func (f *fakeLive) Lost() (map[domain.Kind]uint64, error) { return f.lost, f.lostErr }

// twoEvents returns a fake source with two events followed by io.EOF.
func twoEvents() *fakeLive {
	event := func(pid uint32, name string) domain.Event {
		return domain.Event{
			Kind: domain.KindExec,
			Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
			Exec: &domain.Exec{
				Process:  domain.Process{Key: domain.ProcKey{PID: pid}, Comm: name},
				Filename: "/bin/" + name,
			},
		}
	}
	return &fakeLive{events: []domain.Event{event(10, "first"), event(11, "second")}, end: io.EOF}
}

// testDeps returns dependencies that serve src as the kernel.
func testDeps(src *fakeLive) deps {
	return deps{
		loc:      time.UTC,
		openLive: func() (liveSource, error) { return src, nil },
		origin:   testOrigin,
		ready: func() error {
			src.calls = append(src.calls, "ready")
			return src.ready
		},
	}
}

// testOrigin is a machine and a run of the tests.
func testOrigin() ecs.Origin {
	return ecs.Origin{Version: "9.9.9", Run: "RUN1", Hostname: "lab-01", BootID: "boot-1"}
}

// invoke runs the command line and returns its exit code and output.
func invoke(d deps, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut, d)
	return code, out.String(), errOut.String()
}

// readFile returns the contents of a file the test depends on.
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestExitCodes(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.jsonl")

	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{name: "no arguments", code: exitUsage, stderr: "Usage:"},
		{name: "unknown command", args: []string{"watch"}, code: exitUsage, stderr: `unknown command "watch"`},
		{name: "unknown flag", args: []string{"run", "-x"}, code: exitUsage, stderr: "flag provided but not defined"},
		{name: "run bad output", args: []string{"run", "-output", "xml"}, code: exitUsage, stderr: `unknown output format "xml" (want text, ecs, ocsf or jsonl)`},
		{name: "run unknown kind", args: []string{"run", "-show", "exec,open"}, code: exitUsage, stderr: `unknown kind of event "open"`},
		{name: "replay unknown kind", args: []string{"replay", "-show", "ptrace", replayFile}, code: exitUsage, stderr: `unknown kind of event "ptrace"`},
		{name: "replay empty show", args: []string{"replay", "-show", "", replayFile}, code: exitUsage, stderr: `unknown kind of event ""`},
		{name: "replay trailing comma", args: []string{"replay", "-show", "exec,", replayFile}, code: exitUsage, stderr: `unknown kind of event ""`},
		{name: "replay all in a list", args: []string{"replay", "-show", "exec,all", replayFile}, code: exitUsage, stderr: `unknown kind of event "all"`},
		{name: "unknown kind with jsonl", args: []string{"replay", "-output", "jsonl", "-show", "bogus", replayFile}, code: exitUsage, stderr: `unknown kind of event "bogus"`},
		{name: "replay bad output", args: []string{"replay", "-output", "xml", replayFile}, code: exitUsage, stderr: `unknown output format "xml" (want text, ecs, ocsf or jsonl)`},
		{name: "run with an argument", args: []string{"run", "now"}, code: exitUsage, stderr: "expected 0 argument(s), got 1"},
		{
			name: "exceptions with jsonl", args: []string{"run", "-output", "jsonl", "-exceptions", missing},
			code: exitUsage, stderr: "-exceptions is about alerts, and jsonl output carries none",
		},
		{
			name: "block with jsonl", args: []string{"run", "-output", "jsonl", "-block"},
			code: exitUsage, stderr: "-block refuses what an alert is about, and jsonl output carries none",
		},
		{name: "record takes no block", args: []string{"record", "-block", "-o", "-"}, code: exitUsage, stderr: "flag provided but not defined"},
		{name: "help names the block", args: []string{"help"}, code: exitOK, stdout: "[-metrics TIME] [-block]"},
		{name: "exceptions without a file", args: []string{"run", "-exceptions"}, code: exitUsage, stderr: "flag needs an argument"},
		{name: "replay takes no exceptions", args: []string{"replay", "-exceptions", missing, replayFile}, code: exitUsage, stderr: "flag provided but not defined"},
		{name: "record takes no exceptions", args: []string{"record", "-exceptions", missing}, code: exitUsage, stderr: "flag provided but not defined"},
		{name: "record without -o", args: []string{"record"}, code: exitUsage, stderr: "-o FILE is required"},
		{name: "replay without a file", args: []string{"replay"}, code: exitUsage, stderr: "expected 1 argument(s), got 0"},
		{name: "command help", args: []string{"replay", "-h"}, code: exitOK, stderr: "-output"},
		{name: "version", args: []string{"version"}, code: exitOK, stdout: "shellwatch " + version + "\n"},
		{name: "version flag", args: []string{"--version"}, code: exitOK, stdout: "shellwatch " + version + "\n"},
		{name: "help", args: []string{"help"}, code: exitOK, stdout: "Usage:"},
		{name: "help names the exceptions", args: []string{"help"}, code: exitOK, stdout: "[-exceptions FILE]"},
		{name: "help flag", args: []string{"-h"}, code: exitOK, stdout: "Usage:"},
		{name: "replay missing file", args: []string{"replay", missing}, code: exitError, stderr: "missing.jsonl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := deps{
				loc:    time.UTC,
				origin: testOrigin,
				openLive: func() (liveSource, error) {
					t.Error("the kernel source was opened")
					return nil, errors.New("not expected")
				},
			}
			code, stdout, stderr := invoke(d, tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.code, stderr)
			}
			if !strings.Contains(stdout, tt.stdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.stdout)
			}
			if !strings.Contains(stderr, tt.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.stderr)
			}
		})
	}
}

func TestReplay(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "text", args: []string{"replay", replayFile}, want: replayOutput},
		{name: "default kinds by name", args: []string{"replay", "-show", "loss", replayFile}, want: replayOutput},
		{name: "executions and losses", args: []string{"replay", "-show", "exec,loss", replayFile}, want: replayOutputExec},
		{name: "reverse shells", args: []string{"replay", shellFile}, want: shellOutput},
		{name: "reverse shells with executions", args: []string{"replay", "-show", "exec", shellFile}, want: shellOutputExec},
		{name: "jsonl of reverse shells carries no alert", args: []string{"replay", "-output", "jsonl", shellFile}, want: shellFile},
		{name: "relayed shell", args: []string{"replay", relayFile}, want: relayOutput},
		{name: "relayed shell with the answers", args: []string{"replay", "-show", "holdings", relayFile}, want: relayOutputHoldings},
		{name: "jsonl of a relayed shell carries the answers", args: []string{"replay", "-output", "jsonl", relayFile}, want: relayFile},
		{name: "every kind", args: []string{"replay", "-show", "all", replayFile}, want: replayOutputAll},
		{name: "every kind with spaces", args: []string{"replay", "-show", " all ", replayFile}, want: replayOutputAll},
		{
			name: "every kind by name",
			args: []string{"replay", "-show", "exec,fork,exit,snapshot,cgroup,cgroup_gone,loss", replayFile},
			want: replayOutputAll,
		},
		{
			name: "jsonl carries every event whatever is shown",
			args: []string{"replay", "-output", "jsonl", "-show", "exit", replayFile},
			want: replayFile,
		},
		{name: "jsonl", args: []string{"replay", "-output", "jsonl", replayFile}, want: replayFile},
		{name: "ecs of reverse shells", args: []string{"replay", "-output", "ecs", shellFile}, want: shellOutputECS},
		{name: "ecs of a relayed shell", args: []string{"replay", "-output", "ecs", relayFile}, want: relayOutputECS},
		{name: "ecs whatever is shown", args: []string{"replay", "-output", "ecs", "-show", "all", shellFile}, want: shellOutputECS},
		{name: "ocsf of reverse shells", args: []string{"replay", "-output", "ocsf", shellFile}, want: shellOutputOCSF},
		{name: "ocsf of a relayed shell", args: []string{"replay", "-output", "ocsf", relayFile}, want: relayOutputOCSF},
		{name: "ocsf whatever is shown", args: []string{"replay", "-output", "ocsf", "-show", "all", shellFile}, want: shellOutputOCSF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := invoke(deps{loc: time.UTC}, tt.args...)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			if want := readFile(t, tt.want); stdout != want {
				t.Errorf("stdout = %q\nwant     %q", stdout, want)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want nothing", stderr)
			}
		})
	}
}

// linesOfKinds returns the lines of a text output that are of the given kinds.
func linesOfKinds(output string, kinds ...string) string {
	var b strings.Builder
	for line := range strings.Lines(output) {
		if fields := strings.Fields(line); len(fields) > 1 && slices.Contains(kinds, fields[1]) {
			b.WriteString(line)
		}
	}
	return b.String()
}

func TestReplayShowsTheChosenKinds(t *testing.T) {
	all := readFile(t, replayOutputAll)

	tests := []struct {
		name  string
		show  string
		kinds []string
	}{
		{name: "one kind", show: "cgroup_gone", kinds: []string{"cgroup_gone"}},
		{name: "a list", show: "fork,exit", kinds: []string{"fork", "exit"}},
		{name: "spaces after the commas", show: "fork, exit,  cgroup", kinds: []string{"fork", "exit", "cgroup"}},
		{name: "a repeated kind", show: "snapshot,snapshot", kinds: []string{"snapshot"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Alerts are printed whatever is shown.
			want := linesOfKinds(all, append(slices.Clone(tt.kinds), "alert")...)
			if linesOfKinds(all, tt.kinds...) == "" {
				t.Fatalf("test bug: the recording has no event of the kinds %v", tt.kinds)
			}
			code, stdout, stderr := invoke(deps{loc: time.UTC}, "replay", "-show", tt.show, replayFile)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			if stdout != want {
				t.Errorf("stdout = %q\nwant     %q", stdout, want)
			}
		})
	}
}

// everyKind returns a fake source with one event of every kind, followed by
// io.EOF.
func everyKind() *fakeLive {
	process := domain.Process{Key: domain.ProcKey{PID: 10}, Comm: "demo"}
	events := []domain.Event{
		{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 1, Path: "/", Existing: true}},
		{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{Process: process, ExePath: "/bin/demo"}},
		{Kind: domain.KindFork, Fork: &domain.Fork{Process: process}},
		{Kind: domain.KindExec, Exec: &domain.Exec{Process: process, Filename: "/bin/demo"}},
		{Kind: domain.KindExit, Exit: &domain.Exit{Proc: process.Key}},
		{Kind: domain.KindCgroupGone, CgroupGone: &domain.CgroupGone{ID: 1}},
		{Kind: domain.KindLoss, Loss: &domain.Loss{Lost: map[domain.Kind]uint64{domain.KindFork: 1}}},
	}
	for i := range events {
		events[i].Time = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	}
	return &fakeLive{events: events, end: io.EOF}
}

func TestRunShowsTheChosenKinds(t *testing.T) {
	all := []string{"cgroup", "snapshot", "fork", "exec", "exit", "cgroup_gone", "loss"}

	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "by default", args: []string{"run"}, want: []string{"loss"}},
		{name: "all", args: []string{"run", "-show", "all"}, want: all},
		{name: "a list", args: []string{"run", "-show", "fork,exit"}, want: []string{"fork", "exit"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := invoke(testDeps(everyKind()), tt.args...)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			var got []string
			for line := range strings.Lines(stdout) {
				got = append(got, strings.Fields(line)[1])
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("kinds printed = %v, want %v", got, tt.want)
			}
			// What is left out of the screen was still received.
			if !strings.Contains(stderr, "7 event(s)") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestRunJSONLAndRecordCarryEveryEvent(t *testing.T) {
	for _, args := range [][]string{
		{"run", "-output", "jsonl"},
		{"run", "-output", "jsonl", "-show", "exec"},
		{"record", "-o", "-"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := invoke(testDeps(everyKind()), args...)
			if code != exitOK || strings.Count(stdout, "\n") != 7 {
				t.Errorf("exit code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}
		})
	}
}

// TestReplayStdin replaces os.Stdin, so it must not run in parallel.
func TestReplayStdin(t *testing.T) {
	f, err := os.Open(replayFile)
	if err != nil {
		t.Fatalf("open the recording: %v", err)
	}
	defer f.Close() //nolint:errcheck // read-only file
	stdin := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = stdin })

	code, stdout, stderr := invoke(deps{loc: time.UTC}, "replay", "-")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if want := readFile(t, replayOutput); stdout != want {
		t.Errorf("stdout = %q\nwant     %q", stdout, want)
	}
}

func TestReplayBadRecording(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(path, []byte("nonsense\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := invoke(deps{loc: time.UTC}, "replay", path)
	if code != exitError || !strings.Contains(stderr, "line 1:") {
		t.Errorf("exit code = %d, stderr = %q", code, stderr)
	}
}

func TestRun(t *testing.T) {
	for _, format := range []string{formatText, formatJSONL} {
		t.Run(format, func(t *testing.T) {
			src := twoEvents()
			code, stdout, stderr := invoke(testDeps(src), "run", "-output", format, "-show", "exec")
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			if strings.Count(stdout, "\n") != 2 || !strings.Contains(stdout, "/bin/first") || !strings.Contains(stdout, "/bin/second") {
				t.Errorf("stdout = %q", stdout)
			}
			if !strings.Contains(stderr, "2 event(s)") || strings.Contains(stderr, "WARNING") {
				t.Errorf("stderr = %q", stderr)
			}
			if !src.closed {
				t.Error("the source was not closed")
			}
		})
	}
}

// networkShells returns a fake source with two events, followed by io.EOF, in
// which two unrelated shells have the network as their standard input.
func networkShells() *fakeLive {
	src := twoEvents()
	for i := range src.events {
		e := src.events[i].Exec
		e.Key.StartNs = 1
		e.Stdio[0] = domain.Descriptor{Mode: 0o140777, Sock: domain.Socket{Family: domain.AFInet}}
	}
	return src
}

func TestRunEndsByCountingWhatItSaw(t *testing.T) {
	tests := []struct {
		name   string
		source func() *fakeLive
		args   []string
		alerts int
		stderr string
	}{
		{
			name: "no alert", source: twoEvents, args: []string{"run"},
			stderr: "shellwatch run: 2 event(s), 0 alert(s) in 0 incident(s)\n",
		},
		{
			name: "alerts", source: networkShells, args: []string{"run"}, alerts: 2,
			stderr: "shellwatch run: 2 event(s), 2 alert(s) in 2 incident(s)\n",
		},
		{
			name: "jsonl", source: networkShells, args: []string{"run", "-output", "jsonl"},
			stderr: "shellwatch run: 2 event(s)\n",
		},
		{
			name: "record", source: networkShells, args: []string{"record", "-o", "-"},
			stderr: "shellwatch record: 2 event(s)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := invoke(testDeps(tt.source()), tt.args...)
			if code != exitOK || stderr != tt.stderr {
				t.Errorf("exit code = %d, stderr = %q, want %q", code, stderr, tt.stderr)
			}
			if got := strings.Count(stdout, " alert incident="); got != tt.alerts {
				t.Errorf("%d alert lines, want %d: %q", got, tt.alerts, stdout)
			}
		})
	}
}

func TestRecordToFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	src := twoEvents()

	code, stdout, stderr := invoke(testDeps(src), "record", "-o", path)
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing", stdout)
	}
	got := readFile(t, path)
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "/bin/first") || !strings.Contains(got, "/bin/second") {
		t.Errorf("recording = %q", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("mode = %o, want 600", mode)
	}
	if !src.closed {
		t.Error("the source was not closed")
	}
}

// TestRecordNeverWritesThroughAnExistingPath covers a sensor run as root with
// an output path somebody else got to first.
func TestRecordNeverWritesThroughAnExistingPath(t *testing.T) {
	dir := t.TempDir()

	existing := filepath.Join(dir, "old.jsonl")
	if err := os.WriteFile(existing, []byte("keep me\n"), 0o644); err != nil { //nolint:gosec // the loose mode is the point
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	dangling := filepath.Join(dir, "dangling.jsonl")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{existing, dangling, link} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			src := twoEvents()
			code, _, stderr := invoke(testDeps(src), "record", "-o", path)
			if code != exitError || !strings.Contains(stderr, "already exists") {
				t.Errorf("exit code = %d, stderr = %q, want a refusal", code, stderr)
			}
			if !src.closed {
				t.Error("the source was not closed")
			}
			if len(src.events) != 2 {
				t.Error("events were read although there was nowhere to write them")
			}
		})
	}
	if got := readFile(t, existing); got != "keep me\n" {
		t.Errorf("the existing file now holds %q", got)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the target of the dangling link was created (err = %v)", err)
	}
}

func TestRecordToAMissingDirectory(t *testing.T) {
	src := twoEvents()
	path := filepath.Join(t.TempDir(), "missing", "out.jsonl")

	code, _, stderr := invoke(testDeps(src), "record", "-o", path)
	if code != exitError || !strings.Contains(stderr, "shellwatch record:") {
		t.Errorf("exit code = %d, stderr = %q", code, stderr)
	}
	if !src.closed {
		t.Error("the source was not closed")
	}
}

func TestRecordToStdout(t *testing.T) {
	code, stdout, stderr := invoke(testDeps(twoEvents()), "record", "-o", "-")
	if code != exitOK || strings.Count(stdout, "\n") != 2 {
		t.Errorf("exit code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
}

func TestLiveProblems(t *testing.T) {
	broken := errors.New("ring broke")

	tests := []struct {
		name   string
		change func(*fakeLive)
		code   int
		stderr string
	}{
		{
			name:   "lost events",
			change: func(f *fakeLive) { f.lost = map[domain.Kind]uint64{domain.KindExec: 3} },
			code:   exitOK,
			stderr: "shellwatch: WARNING: events were lost, because the ring was full or the kernel skipped a hook: 3 exec\n",
		},
		{
			name:   "loss counters unreadable",
			change: func(f *fakeLive) { f.lostErr = errors.New("no map") },
			code:   exitOK,
			stderr: "could not read the loss counters: no map",
		},
		{
			name:   "source error",
			change: func(f *fakeLive) { f.end = broken },
			code:   exitError,
			stderr: "read event: ring broke",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := twoEvents()
			tt.change(src)
			code, _, stderr := invoke(testDeps(src), "run")
			if code != tt.code || !strings.Contains(stderr, tt.stderr) {
				t.Errorf("exit code = %d, stderr = %q", code, stderr)
			}
		})
	}
}

func TestOpenLiveFails(t *testing.T) {
	d := deps{
		loc:      time.UTC,
		origin:   testOrigin,
		openLive: func() (liveSource, error) { return nil, ebpfsource.ErrPrivileges },
	}
	out := filepath.Join(t.TempDir(), "out.jsonl")
	for _, args := range [][]string{{"run"}, {"record", "-o", "-"}, {"record", "-o", out}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := invoke(d, args...)
			if code != exitError || stdout != "" {
				t.Errorf("exit code = %d, stdout = %q", code, stdout)
			}
			if !strings.Contains(stderr, ebpfsource.ErrPrivileges.Error()) {
				t.Errorf("stderr = %q, want it to print %v", stderr, ebpfsource.ErrPrivileges)
			}
		})
	}
	// A run that could not start must not leave an empty recording behind.
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a recording was created although nothing was recorded (err = %v)", err)
	}
}

// toolFile is the file of the program that the exceptions of these tests are
// about.
var toolFile = domain.FileID{Dev: 8, Ino: 500}

// toolShells returns a fake source with the control group of a service and then
// the two network shells, the first count of which run the tool in that group.
func toolShells(count int) *fakeLive {
	src := networkShells()
	for i := range src.events[:count] {
		e := src.events[i].Exec
		e.Exe, e.ExeMode, e.CgroupID = toolFile, 0o100755, 7
	}
	group := domain.Event{
		Kind:   domain.KindCgroup,
		Time:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Cgroup: &domain.Cgroup{ID: 7, Path: "/system.slice/tool.service", Existing: true},
	}
	src.events = append([]domain.Event{group}, src.events...)
	return src
}

// loadedExceptions returns what loading a file gives: an exception for the tool
// in its service, one that nothing matches and one that was left out.
func loadedExceptions(t *testing.T) *config.Exceptions {
	t.Helper()
	exception := func(id, cgroup string) detect.Exception {
		return detect.Exception{
			ID: id, Rule: detect.DirectShell, Reason: "expected",
			Executable: detect.Image{File: toolFile, Path: "/usr/bin/tool"}, Cgroup: cgroup,
		}
	}
	set, err := detect.NewExceptions([]detect.Exception{
		exception("tool", "/system.slice/tool.service"),
		exception("unused", "/elsewhere"),
	})
	if err != nil {
		t.Fatalf("NewExceptions: %v", err)
	}
	return &config.Exceptions{
		Set: set, SHA256: "0123abcd",
		Skipped: []config.Skipped{{ID: "absent", Why: "executable /usr/bin/\x1b does not exist here"}},
	}
}

func TestRunWithExceptionsSaysWhatItLoadedAndWhatItCovered(t *testing.T) {
	const start = `shellwatch run: 2 exception(s) from "my \"file\".yaml", sha256 0123abcd` + "\n" +
		`shellwatch run: exception absent left out: "executable /usr/bin/\x1b does not exist here"` + "\n"

	tests := []struct {
		name    string
		covered int
		alerts  int
		end     string
	}{
		{
			name: "nothing covered", covered: 0, alerts: 2,
			end: "shellwatch run: 3 event(s), 2 alert(s) in 2 incident(s)\n" +
				"shellwatch run: exception tool applied 0 time(s)\n",
		},
		{
			name: "one covered", covered: 1, alerts: 1,
			end: "shellwatch run: 3 event(s), 1 alert(s) in 1 incident(s), 1 signal(s) covered by an exception\n" +
				"shellwatch run: exception tool applied 1 time(s)\n",
		},
		{
			name: "all covered", covered: 2,
			end: "shellwatch run: 3 event(s), 0 alert(s) in 0 incident(s), 2 signal(s) covered by an exception\n" +
				"shellwatch run: exception tool applied 2 time(s)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDeps(toolShells(tt.covered))
			loaded := loadedExceptions(t)
			var asked []string
			d.loadExceptions = func(path string) (*config.Exceptions, error) {
				asked = append(asked, path)
				return loaded, nil
			}

			code, stdout, stderr := invoke(d, "run", "-exceptions", `my "file".yaml`)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			if !slices.Equal(asked, []string{`my "file".yaml`}) {
				t.Errorf("files loaded = %q", asked)
			}
			if want := start + tt.end + "shellwatch run: exception unused applied 0 time(s)\n"; stderr != want {
				t.Errorf("stderr = %q\nwant     %q", stderr, want)
			}
			if got := strings.Count(stdout, " alert incident="); got != tt.alerts {
				t.Errorf("%d alert lines, want %d: %q", got, tt.alerts, stdout)
			}
		})
	}
}

// blockingDeps returns dependencies whose kernel source refuses executions,
// and where what it was told to refuse is kept.
func blockingDeps(t *testing.T, src *fakeLive, asked *[]ebpfsource.Block) deps {
	t.Helper()
	d := testDeps(src)
	d.openLive = func() (liveSource, error) {
		t.Error("the kernel source was opened without being told to refuse")
		return nil, errors.New("not expected")
	}
	d.openBlocking = func(b ebpfsource.Block) (liveSource, error) {
		*asked = append(*asked, b)
		return src, nil
	}
	return d
}

func TestRunThatRefusesTellsTheKernelSideWhatTheEngineKnows(t *testing.T) {
	// The second of the two shells on a connection was refused.
	src := networkShells()
	asker := src.events[1].Exec.Process
	src.events[1] = domain.Event{
		Kind: domain.KindRefused, Time: src.events[1].Time,
		Refused: &domain.Refused{Process: asker, Filename: "/bin/sh", Name: "sh", Asker: "nc", ByFile: true},
	}
	var asked []ebpfsource.Block
	d := blockingDeps(t, src, &asked)
	loaded := loadedExceptions(t)
	d.loadExceptions = func(string) (*config.Exceptions, error) { return loaded, nil }

	code, stdout, stderr := invoke(d, "run", "-block", "-exceptions", "file.yaml")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if len(asked) != 1 || !slices.Equal(asked[0].Shells, detect.NamedShells()) || !slices.Equal(asked[0].Excepted, []domain.FileID{toolFile}) {
		t.Errorf("the kernel side was told %+v, want the shells of the engine and the tool once", asked)
	}
	for _, want := range []string{
		"shellwatch run: refusing the execution of a shell on a connection; 1 program(s) named by exceptions are let through\n",
		"shellwatch run: 2 event(s), 2 alert(s) in 2 incident(s), 1 execution(s) refused\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to hold %q", stderr, want)
		}
	}
	if strings.Contains(stderr, "WARNING") {
		t.Errorf("stderr = %q warns about an exception that names no shell", stderr)
	}
	if !strings.Contains(stdout, `refused="/bin/sh" because=file`) || !strings.Contains(stdout, `"the execution was refused"`) {
		t.Errorf("stdout = %q, want an alert that says what was refused", stdout)
	}
}

// A refusal has its place in both forms for other tools.
func TestRunThatRefusesSaysSoInTheFormsForOtherTools(t *testing.T) {
	for format, has := range map[string]func(map[string]any) bool{
		formatECS: func(line map[string]any) bool {
			event, _ := line["event"].(map[string]any)
			types, _ := json.Marshal(event["type"])
			return string(types) == `["denied"]`
		},
		formatOCSF: func(line map[string]any) bool {
			return line["disposition_id"] == float64(2) && line["action_id"] == float64(2)
		},
	} {
		src := networkShells()
		asker := src.events[1].Exec.Process
		src.events[1] = domain.Event{
			Kind: domain.KindRefused, Time: src.events[1].Time,
			Refused: &domain.Refused{Process: asker, Filename: "/bin/sh", Name: "sh", Asker: "nc", ByFile: true},
		}
		var asked []ebpfsource.Block
		code, stdout, stderr := invoke(blockingDeps(t, src, &asked), "run", "-block", "-output", format)
		if code != exitOK || len(asked) != 1 {
			t.Fatalf("%s: exit code = %d, the kernel side was asked %d time(s), stderr: %s", format, code, len(asked), stderr)
		}
		lines := objects(t, stdout)
		if len(lines) != 2 {
			t.Fatalf("%s: %d lines, want 2: %s", format, len(lines), stdout)
		}
		if has(lines[0]) || !has(lines[1]) {
			t.Errorf("%s: want only the second alert to say that an execution was refused: %s", format, stdout)
		}
	}
}

func TestRunThatRefusesWarnsAboutAnExceptionThatNamesAShell(t *testing.T) {
	set, err := detect.NewExceptions([]detect.Exception{
		{ID: "job", Rule: detect.DirectShell, Reason: "expected", Executable: detect.Image{File: toolFile, Path: "/usr/bin/bash"}, Cgroup: "/jobs"},
		{ID: "relay", Rule: detect.RelayedShell, Reason: "expected", Executable: detect.Image{File: toolFile, Path: "/usr/bin/bash"}, Cgroup: "/jobs"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var asked []ebpfsource.Block
	d := blockingDeps(t, twoEvents(), &asked)
	d.loadExceptions = func(string) (*config.Exceptions, error) { return &config.Exceptions{Set: set, SHA256: "0123abcd"}, nil }

	code, _, stderr := invoke(d, "run", "-block", "-exceptions", "file.yaml")
	if code != exitOK || strings.Count(stderr, "WARNING") != 1 ||
		!strings.Contains(stderr, "WARNING: exception job names a shell, so that shell is refused nowhere on this machine") {
		t.Errorf("exit code = %d, stderr = %q, want one warning about the exception job", code, stderr)
	}
}

func TestRunThatCannotRefuseDoesNotStart(t *testing.T) {
	why := fmt.Errorf("%w: the BPF security module is not active on this kernel", ebpfsource.ErrCannotBlock)
	d := deps{
		loc:    time.UTC,
		origin: testOrigin,
		openLive: func() (liveSource, error) {
			t.Error("the sensor started without refusing")
			return twoEvents(), nil
		},
		openBlocking: func(ebpfsource.Block) (liveSource, error) { return nil, why },
	}
	code, stdout, stderr := invoke(d, "run", "-block")
	if code != exitError || stdout != "" {
		t.Errorf("exit code = %d, stdout = %q", code, stdout)
	}
	if want := "shellwatch run: this kernel cannot refuse an execution: the BPF security module is not active on this kernel\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

func TestRunWithoutBlockAsksForNoRefusal(t *testing.T) {
	d := testDeps(networkShells())
	d.openBlocking = func(ebpfsource.Block) (liveSource, error) {
		t.Error("the kernel source was told to refuse")
		return nil, errors.New("not expected")
	}
	if code, _, stderr := invoke(d, "run"); code != exitOK || strings.Contains(stderr, "refus") {
		t.Errorf("exit code = %d, stderr = %q", code, stderr)
	}
}

func TestRunDoesNotStartWhenTheExceptionsCannotBeLoaded(t *testing.T) {
	broken := errors.New("the file is empty")
	d := deps{
		loc:    time.UTC,
		origin: testOrigin,
		openLive: func() (liveSource, error) {
			t.Error("the kernel source was opened")
			return nil, errors.New("not expected")
		},
		loadExceptions: func(string) (*config.Exceptions, error) { return nil, broken },
	}

	code, stdout, stderr := invoke(d, "run", "-exceptions", "bad.yaml")
	if code != exitError || stdout != "" {
		t.Errorf("exit code = %d, stdout = %q", code, stdout)
	}
	if want := "shellwatch run: the file is empty\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

// A run that never started has nothing to say about what its exceptions did.
func TestRunThatCannotStartReportsNoExceptionCounts(t *testing.T) {
	loaded := loadedExceptions(t)
	d := deps{
		loc:            time.UTC,
		origin:         testOrigin,
		openLive:       func() (liveSource, error) { return nil, ebpfsource.ErrPrivileges },
		loadExceptions: func(string) (*config.Exceptions, error) { return loaded, nil },
	}

	code, _, stderr := invoke(d, "run", "-exceptions", "file.yaml")
	if code != exitError {
		t.Errorf("exit code = %d, want %d", code, exitError)
	}
	if strings.Contains(stderr, "applied") {
		t.Errorf("stderr counts what the exceptions did in a run that did not start: %q", stderr)
	}
	if !strings.Contains(stderr, ebpfsource.ErrPrivileges.Error()) {
		t.Errorf("stderr = %q, want the reason the run did not start", stderr)
	}
}

func TestTheRealCommandLoadsExceptionsFromTheFileItIsGiven(t *testing.T) {
	_, err := liveDeps().loadExceptions(filepath.Join(t.TempDir(), "missing.yaml"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want it to wrap %v", err, fs.ErrNotExist)
	}
}

// pipedShell returns a fake source with the execution of a shell between pipes
// and the answer to what is asked about it, followed by io.EOF.
func pipedShell() *fakeLive {
	pipe := domain.FileID{Dev: 13, Ino: 100}
	p := domain.Process{Key: domain.ProcKey{PID: 10, StartNs: 1}, Comm: "sh"}
	for fd := range p.Stdio {
		p.Stdio[fd] = domain.Descriptor{File: pipe, Mode: 0o010600}
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return &fakeLive{events: []domain.Event{
		{Kind: domain.KindExec, BootNs: 1, Time: at, Exec: &domain.Exec{Process: p, Filename: "/bin/sh"}},
		{Kind: domain.KindHoldings, BootNs: 2, Time: at, Holdings: &domain.Holdings{Files: []domain.FileID{pipe}}},
	}, end: io.EOF}
}

func TestTheLiveCommandsPassTheQuestionsToTheSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	tests := []struct {
		name string
		args []string
		// file is where the events are written, when not to standard output.
		file   string
		events bool
	}{
		{name: "run", args: []string{"run", "-show", "all"}},
		{name: "run with jsonl", args: []string{"run", "-output", "jsonl"}, events: true},
		{name: "record to standard output", args: []string{"record", "-o", "-"}, events: true},
		{name: "record to a file", args: []string{"record", "-o", path}, file: path, events: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := pipedShell()
			code, stdout, stderr := invoke(testDeps(src), tt.args...)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			want := []domain.FileID{{Dev: 13, Ino: 100}}
			if len(src.asked) == 0 || !slices.Equal(src.asked[0].Files, want) {
				t.Errorf("asked = %+v, want first a question about the pipe", src.asked)
			}
			if tt.file != "" {
				stdout = readFile(t, tt.file)
			}
			if tt.events && (strings.Count(stdout, "\n") != 2 || !strings.Contains(stdout, `"kind":"holdings"`)) {
				t.Errorf("events written = %q, want the execution and the answer", stdout)
			}
		})
	}
}

// objects reads each line of an output as a JSON object.
func objects(t *testing.T, output string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(output) {
		var object map[string]any
		if err := json.Unmarshal([]byte(line), &object); err != nil {
			t.Fatalf("not JSON: %v: %q", err, line)
		}
		out = append(out, object)
	}
	return out
}

func TestRunWritesAlertsForOtherToolsWithTheMachineAndTheRun(t *testing.T) {
	src := networkShells()
	src.events = append(src.events, everyKind().events...)
	code, stdout, stderr := invoke(testDeps(src), "run", "-output", "ecs")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if want := "shellwatch run: 9 event(s), 2 alert(s) in 2 incident(s)\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	lines := objects(t, stdout)
	// Two alerts and the loss: the other events are not written.
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3: %s", len(lines), stdout)
	}
	for i, line := range lines {
		id := fmt.Sprintf("RUN1-%d", i+1)
		event, _ := line["event"].(map[string]any)
		host, _ := json.Marshal(line["host"])
		agent, _ := json.Marshal(line["agent"])
		if event["id"] != id || string(host) != `{"boot":{"id":"boot-1"},"hostname":"lab-01"}` ||
			string(agent) != `{"ephemeral_id":"RUN1","type":"shellwatch","version":"9.9.9"}` {
			t.Errorf("line %d: id %v, host %s, agent %s", i+1, event["id"], host, agent)
		}
	}
}

// In the form of OCSF the two alerts are findings and the loss is an error of
// the application, all three with the machine and the run.
func TestRunWritesFindingsOfOCSFWithTheMachineAndTheRun(t *testing.T) {
	src := networkShells()
	src.events = append(src.events, everyKind().events...)
	code, stdout, stderr := invoke(testDeps(src), "run", "-output", "ocsf")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if want := "shellwatch run: 9 event(s), 2 alert(s) in 2 incident(s)\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
	lines := objects(t, stdout)
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3: %s", len(lines), stdout)
	}
	classes := map[float64]int{}
	for i, line := range lines {
		metadata, _ := line["metadata"].(map[string]any)
		device, _ := json.Marshal(line["device"])
		product, _ := json.Marshal(metadata["product"])
		if metadata["uid"] != fmt.Sprintf("RUN1-%d", i+1) || metadata["version"] != "1.10.0" ||
			string(device) != `{"boot_uid":"boot-1","hostname":"lab-01","type":"Unknown","type_id":0}` ||
			string(product) != `{"name":"shellwatch","vendor_name":"shellwatch","version":"9.9.9"}` {
			t.Errorf("line %d: metadata %v, device %s", i+1, metadata, device)
		}
		class, _ := line["class_uid"].(float64)
		classes[class]++
	}
	if classes[2004] != 2 || classes[6008] != 1 {
		t.Errorf("classes = %v, want two findings and one error", classes)
	}
}

func TestRunWithExceptionsWritesAlertsForOtherTools(t *testing.T) {
	d := testDeps(toolShells(1))
	loaded := loadedExceptions(t)
	d.loadExceptions = func(string) (*config.Exceptions, error) { return loaded, nil }

	code, stdout, stderr := invoke(d, "run", "-output", "ecs", "-exceptions", "file.yaml")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if got := objects(t, stdout); len(got) != 1 {
		t.Errorf("%d alerts, want the one that is not covered: %s", len(got), stdout)
	}
	if !strings.Contains(stderr, "exception tool applied 1 time(s)") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestEveryRunOfTheRealCommandHasAnIDOfItsOwn(t *testing.T) {
	first, second := liveDeps().origin(), liveDeps().origin()
	if first.Run == "" || first.Run == second.Run || first.Version != version {
		t.Errorf("origins = %+v and %+v", first, second)
	}
}

// liveCommands are the commands that watch the kernel, each with where its
// events go.
func liveCommands(t *testing.T) []struct{ args []string } {
	t.Helper()
	return []struct{ args []string }{
		{args: []string{"run"}},
		{args: []string{"run", "-output", "ecs"}},
		{args: []string{"run", "-output", "ocsf"}},
		{args: []string{"run", "-output", "jsonl"}},
		{args: []string{"record", "-o", "-"}},
		{args: []string{"record", "-o", filepath.Join(t.TempDir(), "out.jsonl")}},
	}
}

func TestPrivilegesAreGivenUpAndReadySaidBeforeTheFirstEvent(t *testing.T) {
	for _, command := range liveCommands(t) {
		t.Run(strings.Join(command.args, " "), func(t *testing.T) {
			src := twoEvents()
			d := testDeps(src)
			// The origin is asked for when the sink of run is made.
			d.origin = func() ecs.Origin {
				src.calls = append(src.calls, "sink")
				return testOrigin()
			}
			want := []string{"sink", "give up", "ready", "next", "next", "next"}
			if command.args[0] == "record" {
				want = want[1:]
				if out := command.args[2]; out != "-" {
					src.onGiveUp = func() {
						if _, err := os.Stat(out); err != nil {
							t.Errorf("the recording was not open yet: %v", err)
						}
					}
				}
			}
			if code, _, stderr := invoke(d, command.args...); code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			if !slices.Equal(src.calls, want) {
				t.Errorf("calls = %q, want %q", src.calls, want)
			}
		})
	}
}

func TestARunThatCannotGiveUpOrSayReadyReadsNothing(t *testing.T) {
	boom := errors.New("boom")
	for _, tt := range []struct {
		name          string
		giveUp, ready error
		calls         []string
	}{
		{name: "the privileges are not given up", giveUp: boom, calls: []string{"give up"}},
		{name: "nobody can be told", ready: boom, calls: []string{"give up", "ready"}},
	} {
		for _, command := range liveCommands(t) {
			t.Run(tt.name+", "+strings.Join(command.args, " "), func(t *testing.T) {
				src := twoEvents()
				src.giveUp, src.ready = tt.giveUp, tt.ready
				code, stdout, stderr := invoke(testDeps(src), command.args...)
				if want := "shellwatch " + command.args[0] + ": boom\n"; code != exitError || stderr != want {
					t.Errorf("exit code = %d, stderr = %q, want %d and %q", code, stderr, exitError, want)
				}
				if stdout != "" || len(src.events) != 2 {
					t.Errorf("stdout = %q, %d events left, want nothing read", stdout, len(src.events))
				}
				if !slices.Equal(src.calls, tt.calls) || !src.closed {
					t.Errorf("calls = %q (closed: %t), want %q", src.calls, src.closed, tt.calls)
				}
			})
		}
	}
}

func TestABuildThatCannotGiveUpPrivilegesOnlyWarns(t *testing.T) {
	for _, command := range liveCommands(t) {
		t.Run(strings.Join(command.args, " "), func(t *testing.T) {
			src := twoEvents()
			src.giveUp = fmt.Errorf("keep: %w", errors.ErrUnsupported)
			code, _, stderr := invoke(testDeps(src), command.args...)
			want := "shellwatch " + command.args[0] + ": WARNING: this build cannot give up its privileges"
			if code != exitOK || !strings.HasPrefix(stderr, want) || !strings.Contains(stderr, "2 event(s)") {
				t.Errorf("exit code = %d, stderr = %q", code, stderr)
			}
			if !slices.Contains(src.calls, "ready") || len(src.events) != 0 {
				t.Errorf("calls = %q, %d events left", src.calls, len(src.events))
			}
		})
	}
}

// A service is started again when it fails, and a recording is never written
// over: what a run that did not start leaves behind stops the next one.
func TestARunThatDoesNotStartLeavesNoRecording(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	src := twoEvents()
	src.giveUp = errors.New("boom")
	invoke(testDeps(src), "record", "-o", out)
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an empty recording was left behind (err = %v)", err)
	}
}

func TestReplayNeitherGivesUpNorSaysReady(t *testing.T) {
	d := deps{
		loc: time.UTC,
		openLive: func() (liveSource, error) {
			t.Error("the kernel source was opened")
			return nil, errors.New("not expected")
		},
		ready: func() error {
			t.Error("ready was said")
			return nil
		},
	}
	for _, format := range []string{formatText, formatECS, formatOCSF, formatJSONL} {
		if code, _, stderr := invoke(d, "replay", "-output", format, shellFile); code != exitOK || stderr != "" {
			t.Errorf("%s: exit code = %d, stderr = %q", format, code, stderr)
		}
	}
}

func TestTheHelpNamesEveryKindOfEvent(t *testing.T) {
	_, list, found := strings.Cut(usage, "separated by commas:")
	list, _, ended := strings.Cut(list, "or all.")
	if !found || !ended {
		t.Fatal("the help does not say which kinds of event -show takes")
	}
	var named []string
	for name := range strings.SplitSeq(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			named = append(named, name)
		}
	}
	known := 0
	for k := domain.Kind(1); k < 64; k++ {
		if _, ok := domain.ParseKind(k.String()); !ok {
			continue
		}
		known++
		if !slices.Contains(named, k.String()) {
			t.Errorf("the help does not name %s", k)
		}
	}
	if known != len(named) {
		t.Errorf("the help names %q, and there are %d kinds", named, known)
	}
}

func TestTheMetricsOfARun(t *testing.T) {
	code, stdout, stderr := invoke(testDeps(twoEvents()), "run", "-output", "ecs", "-metrics", "1h")
	if code != exitOK || strings.Count(stdout, "\n") != 1 || !strings.Contains(stdout, `"events_by_kind":[{"kind":"exec","count":2}]`) {
		t.Errorf("exit code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	for _, args := range [][]string{{"-metrics", "1h"}, {"-output", "jsonl", "-metrics", "1h"}, {"-output", "ocsf", "-metrics", "1h"}, {"-output", "ecs", "-metrics", "1ms"}, {"-output", "ecs", "-metrics", "-1h"}} {
		src := twoEvents()
		if code, _, stderr := invoke(testDeps(src), append([]string{"run"}, args...)...); code != exitUsage || !strings.Contains(stderr, "-metrics needs") || len(src.calls) != 0 {
			t.Errorf("%v: exit code = %d, stderr = %q", args, code, stderr)
		}
	}
}

func TestBaselineNeverProposesAReverseShell(t *testing.T) {
	code, stdout, stderr := invoke(deps{}, "baseline", shellFile)
	if code != exitOK || stderr != "" || !strings.Contains(stdout, "LOOK AT THESE FIRST") || !strings.HasSuffix(stdout, "exceptions: []\n") {
		t.Errorf("exit code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	if code, _, stderr := invoke(deps{}, "baseline", "no-such-file"); code != exitError || stderr == "" {
		t.Errorf("no file: exit code = %d, stderr = %q", code, stderr)
	}
}
