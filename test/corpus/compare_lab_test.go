//go:build linux && (amd64 || arm64)

/*
 * @file compare_lab_test.go
 * @brief The comparison: runs the attack corpus and the benign suite next to another tool, or next to
 *        shellwatch under the same conditions, and writes down what it says about each case.
 * @author Santiago Caicedo
 */

package corpus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/app/detect"
)

// Environment of the comparison.
const (
	// compareEnv names the tool to run: falco, tetragon, tracee or
	// shellwatch. Without it the comparison is skipped.
	compareEnv = "SHELLWATCH_COMPARE"
	// compareConfigEnv is the configuration: default, the one used when it is
	// empty, or closest.
	compareConfigEnv = "SHELLWATCH_COMPARE_CONFIG"
	// compareDirEnv is the directory fetch.sh unpacked the tools into.
	compareDirEnv = "SHELLWATCH_COMPARE_DIR"
	// compareReportEnv is a path without extension: the results are written
	// to it with .md and .json added.
	compareReportEnv = "SHELLWATCH_COMPARE_REPORT"
)

// The addresses the two ends use. Rules about the network commonly leave out
// the loopback and private networks, as those of Falco do, so a shell to
// 127.0.0.1 would hide what they can see of a shell to an attacker. These are
// addresses reserved for documentation, given to the loopback device for the
// length of the run.
const (
	compareHost4 = "203.0.113.10"
	compareHost6 = "2001:db8::10"
)

// How long the comparison waits.
const (
	// startup is for a tool to begin to watch.
	startup = 2 * time.Minute
	// drain is what a tool is given to handle what it has already seen before
	// the canary that closes a case is run: their pipelines do not keep the
	// order of the kernel.
	drain = time.Second
)

// What a tool can have said about a case.
const (
	outDetected = "detected"
	outPolicy   = "policy event"
	outLogged   = "logged, no alert"
	outMissed   = "missed"
	outSilent   = "nothing"
	outNotRun   = "not run"
)

// watcher is a tool that is watching.
type watcher interface {
	// settle returns once the tool has reported what happened so far.
	settle(t *testing.T)
	mark() int
	since(mark int) []finding
}

// process is a tool that runs as a process of its own.
type process struct {
	spec   toolSpec
	host   string
	cmd    *exec.Cmd
	exited chan error
	output string
	logs   string

	offset   int64
	partial  []byte
	findings []finding
	// canaries are the processes and the ports of the canaries, which are
	// left out of everything.
	canaryPIDs  map[int]bool
	canaryPorts map[int]bool
}

// read takes in what the tool has written since the last time.
func (p *process) read(t *testing.T) {
	t.Helper()
	file, err := os.Open(p.output)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Seek(p.offset, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	p.offset += int64(len(data))
	p.partial = append(p.partial, data...)
	for {
		line, rest, ok := bytes.Cut(p.partial, []byte("\n"))
		if !ok {
			return
		}
		if f, ok := p.spec.parse(line); ok {
			p.findings = append(p.findings, f)
		}
		p.partial = rest
	}
}

// failed stops the test with the end of what the tool logged.
func (p *process) failed(t *testing.T, why string) {
	t.Helper()
	logs, _ := os.ReadFile(p.logs)
	if len(logs) > 4000 {
		logs = logs[len(logs)-4000:]
	}
	t.Fatalf("%s\nthe end of its log:\n%s", why, logs)
}

// sing runs a canary once and reports whether the tool reported it within wait.
func (p *process) sing(t *testing.T, c canary, wait time.Duration) bool {
	t.Helper()
	port := 0
	if c.network {
		ln, err := net.Listen("tcp4", net.JoinHostPort(p.host, strconv.Itoa(c.listen)))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port = ln.Addr().(*net.TCPAddr).Port
		p.canaryPorts[port] = true
		go func() {
			if conn, err := ln.Accept(); err == nil {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}
		}()
	}
	argv := c.command(p.host, port)
	from := len(p.findings)
	cmd := exec.Command(argv[0], argv[1:]...)
	if err := cmd.Run(); err != nil {
		t.Fatalf("run the canary %v: %v", argv, err)
	}
	pid := cmd.Process.Pid
	p.canaryPIDs[pid] = true
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		p.read(t)
		if slices.ContainsFunc(p.findings[from:], func(f finding) bool {
			if c.rule == "" {
				return f.PID == pid
			}
			return (f.Rule == c.rule || strings.HasPrefix(f.Rule, c.rule+"/")) && (f.PID == pid || slices.Contains(f.Ports, port))
		}) {
			return true
		}
		select {
		case err := <-p.exited:
			p.failed(t, fmt.Sprintf("the tool ended: %v", err))
		default:
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

// settle implements watcher with the barrier of the tool.
func (p *process) settle(t *testing.T) {
	t.Helper()
	time.Sleep(drain)
	for range 5 {
		if p.sing(t, p.spec.barrier, quiet/5) {
			return
		}
	}
	p.failed(t, "the tool stopped reporting "+p.spec.barrier.name)
}

// mark implements watcher.
func (p *process) mark() int { return len(p.findings) }

// since implements watcher, without what the canaries caused.
func (p *process) since(mark int) []finding {
	var list []finding
	for _, f := range p.findings[mark:] {
		if p.canaryPIDs[f.PID] || slices.ContainsFunc(f.Ports, func(port int) bool { return p.canaryPorts[port] }) {
			continue
		}
		list = append(list, f)
	}
	return list
}

// startTool starts a tool and returns once it has reported all of its canaries.
func startTool(t *testing.T, s toolSpec, host, logs string) *process {
	t.Helper()
	p := &process{spec: s, host: host, exited: make(chan error, 1), output: s.output, logs: logs,
		canaryPIDs: make(map[int]bool), canaryPorts: make(map[int]bool)}
	stderr, err := os.Create(logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stderr.Close() })
	p.cmd = exec.Command(s.argv[0], s.argv[1:]...)
	p.cmd.Dir = t.TempDir()
	p.cmd.Stderr = stderr
	p.cmd.Stdout = stderr
	if p.output == "" {
		p.output = filepath.Join(t.TempDir(), "output")
		stdout, err := os.Create(p.output)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stdout.Close() })
		p.cmd.Stdout = stdout
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start the tool: %v", err)
	}
	go func() { p.exited <- p.cmd.Wait() }()
	t.Cleanup(func() {
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.exited:
		case <-time.After(quiet):
			_ = p.cmd.Process.Kill()
		}
	})

	for _, c := range append([]canary{s.barrier}, s.ready...) {
		for deadline := time.Now().Add(startup); !p.sing(t, c, time.Second); {
			if time.Now().After(deadline) {
				p.failed(t, "the tool never reported "+c.name)
			}
		}
		t.Logf("watching: saw %s", c.name)
	}
	return p
}

// sensor is shellwatch in the place of a tool.
type sensor struct{ l *lab }

// settle implements watcher.
func (s sensor) settle(t *testing.T) { s.l.settle(t) }

// mark implements watcher.
func (s sensor) mark() int { return s.l.mark() }

// since implements watcher.
func (s sensor) since(mark int) []finding {
	var list []finding
	for _, a := range s.l.since(mark) {
		f := finding{Kind: kindAlert, Rule: string(a.Rule), Process: a.Process.Comm, PID: int(a.Process.Key.PID)}
		for i := range a.Lineage {
			f.Parents = append(f.Parents, int(a.Lineage[i].Key.PID))
		}
		for i := range a.Process.Stdio {
			sock := &a.Process.Stdio[i].Sock
			f.Ports = append(f.Ports, int(sock.Local.Port()), int(sock.Remote.Port()))
		}
		for i := range a.Relays {
			sock := &a.Relays[i].Socket
			f.Ports = append(f.Ports, int(sock.Local.Port()), int(sock.Remote.Port()))
		}
		list = append(list, f)
	}
	return list
}

// cgroups is where the unified hierarchy of control groups is.
const cgroups = "/sys/fs/cgroup"

// family follows the processes a script starts, while it runs. Some tools name
// only the parent of a process, or nobody, and a service that puts itself in
// the background leaves its parent behind. So the script is given a control
// group of its own, which whatever it starts stays in, and /proc is read for
// what descends from it or shares its session.
type family struct {
	root  int
	group string
	stop  chan struct{}
	done  chan map[int]bool
}

// newGroup makes a control group for one case and removes it at the end.
func newGroup(t *testing.T) string {
	t.Helper()
	group, err := os.MkdirTemp(cgroups, "compare-")
	if err != nil {
		t.Fatalf("make a control group: %v", err)
	}
	// It cannot be removed while something is still in it; then it stays in
	// a machine that is thrown away.
	t.Cleanup(func() { _ = os.Remove(group) })
	return group
}

// follow starts following what root starts, which is in the control group.
func follow(root int, group string) *family {
	f := &family{root: root, group: group, stop: make(chan struct{}), done: make(chan map[int]bool, 1)}
	go func() {
		members := map[int]bool{root: true}
		for {
			f.look(members)
			select {
			case <-f.stop:
				f.done <- members
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return f
}

// look adds to members the processes that belong to the script now.
func (f *family) look(members map[int]bool) {
	in, _ := os.ReadFile(filepath.Join(f.group, "cgroup.procs"))
	for _, field := range strings.Fields(string(in)) {
		if pid, err := strconv.Atoi(field); err == nil {
			members[pid] = true
		}
	}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || members[pid] {
			continue
		}
		stat, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		// After the name: state, parent, group, session.
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) < 4 {
			continue
		}
		parent, _ := strconv.Atoi(fields[1])
		session, _ := strconv.Atoi(fields[3])
		if members[parent] || session == f.root {
			members[pid] = true
		}
	}
}

// members stops following and returns the processes seen.
func (f *family) members() map[int]bool {
	close(f.stop)
	return <-f.done
}

// attribute splits what was said during a case into what is about it and what
// cannot be tied to it. A finding is about the case when its process is one
// that descends from the script, by /proc or by the parents the tool names, or
// has its session; when it is about the port of this run; or, with containers,
// when it is about a container, as only the case runs in one. What is about
// the harness itself, which plays the attacker on the same machine, is left
// out: an attacker is somewhere else.
func attribute(said []finding, members map[int]bool, root, port int, contained bool) (mine, loose []finding) {
	harness := os.Getpid()
	known := maps.Clone(members)
	if known == nil {
		known = map[int]bool{}
	}
	delete(known, harness)
	for _, f := range said {
		if f.PID == harness {
			continue
		}
		tied := known[f.PID] ||
			(root != 0 && (f.Session == root || slices.ContainsFunc(f.Parents, func(pid int) bool { return known[pid] }))) ||
			(port != 0 && slices.Contains(f.Ports, port)) ||
			(contained && f.Container != "")
		if tied {
			known[f.PID] = true
			mine = append(mine, f)
		} else {
			loose = append(loose, f)
		}
	}
	return mine, loose
}

// said is a distinct thing a tool said, and how many times.
type said struct {
	Kind    string `json:"kind"`
	Rule    string `json:"rule"`
	Process string `json:"process"`
	Times   int    `json:"times"`
	// AnyProgram marks noise that was about the harness's own script: the
	// rule then counts for nothing, whichever program it is about.
	AnyProgram bool `json:"any_program,omitempty"`
}

// sum counts the distinct things of a list.
func sum(list []finding) []said {
	var out []said
	for _, f := range list {
		at := slices.IndexFunc(out, func(s said) bool { return s.Kind == f.Kind && s.Rule == f.Rule && s.Process == f.Process })
		if at < 0 {
			at = len(out)
			out = append(out, said{Kind: f.Kind, Rule: f.Rule, Process: f.Process})
		}
		out[at].Times++
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Kind+out[i].Rule+out[i].Process < out[j].Kind+out[j].Rule+out[j].Process
	})
	return out
}

// outcome puts what was said about a case into the words of the table.
func outcome(mine []finding, nothing string) string {
	has := func(kind string) bool {
		return slices.ContainsFunc(mine, func(f finding) bool { return f.Kind == kind })
	}
	switch {
	case has(kindAlert):
		return outDetected
	case has(kindPolicy):
		return outPolicy
	case has(kindLog):
		return outLogged
	}
	return nothing
}

// comparison is one run of one tool in one configuration.
type comparison struct {
	Tool    string `json:"tool"`
	Config  string `json:"config"`
	Version string `json:"version"`
	Kernel  string `json:"kernel"`
	Image   string `json:"image,omitempty"`
	Address string `json:"address"`
	// Noise is what the tool said when the harness ran and nothing attacked.
	Noise      []said  `json:"noise"`
	Techniques []entry `json:"techniques"`
	Scenarios  []entry `json:"scenarios"`
}

// entry is what happened with one technique or scenario.
type entry struct {
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
	Why     string `json:"why,omitempty"`
	About   []said `json:"about,omitempty"`
	// Loose is what was said during the case and could not be tied to it. It
	// is not counted.
	Loose []said `json:"unattributed,omitempty"`
}

// fill sets what was said, leaving out of it the alerts and the policy events
// that the control showed the harness causes by itself. Those are kept with the
// loose ones. Plain records stay: that a shell was executed is recorded for the
// harness and for an attack alike, and neither is an alert.
func (c *comparison) fill(e *entry, mine, loose []finding, nothing string) {
	var kept []finding
	for _, f := range mine {
		if f.Kind != kindLog && slices.ContainsFunc(c.Noise, func(n said) bool {
			return n.Kind == f.Kind && n.Rule == f.Rule && (n.AnyProgram || n.Process == f.Process)
		}) {
			loose = append(loose, f)
			continue
		}
		kept = append(kept, f)
	}
	e.About, e.Loose, e.Outcome = sum(kept), sum(loose), outcome(kept, nothing)
}

// names writes the rules of a list, each with the programs it was about.
// Records without a verdict are only named when there is nothing else.
func names(list []said) string {
	top := kindLog
	for _, s := range list {
		if s.Kind == kindAlert || (s.Kind == kindPolicy && top == kindLog) {
			top = s.Kind
		}
	}
	var rules []string
	programs := map[string][]string{}
	for _, s := range list {
		if s.Kind == kindLog && top != kindLog {
			continue
		}
		if _, ok := programs[s.Rule]; !ok {
			rules = append(rules, s.Rule)
		}
		if !slices.Contains(programs[s.Rule], s.Process) {
			programs[s.Rule] = append(programs[s.Rule], s.Process)
		}
	}
	for i, rule := range rules {
		rules[i] = fmt.Sprintf("`%s` (%s)", rule, strings.Join(programs[rule], ", "))
	}
	return strings.Join(rules, "; ")
}

// write writes the results as they are so far, to a file of each form.
func (c *comparison) write(t *testing.T) {
	t.Helper()
	base := os.Getenv(compareReportEnv)
	if base == "" {
		return
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".json", append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s, %s configuration. %s. Kernel %s", c.Tool, c.Config, c.Version, c.Kernel)
	if c.Image != "" {
		b.WriteString(", techniques in containers")
	}
	fmt.Fprintf(&b, ". Both ends on %s.\n\n", c.Address)
	table := func(title string, list []entry) {
		count := map[string]int{}
		for i := range list {
			count[list[i].Outcome]++
		}
		var totals []string
		for _, o := range []string{outDetected, outPolicy, outLogged, outMissed, outSilent, outNotRun} {
			if count[o] > 0 {
				totals = append(totals, fmt.Sprintf("%s: %d", o, count[o]))
			}
		}
		fmt.Fprintf(&b, "%ss: %s.\n\n| %s | Outcome | Rules |\n| --- | --- | --- |\n", title, strings.Join(totals, ", "), title)
		for i := range list {
			e := &list[i]
			what := e.Outcome
			if e.Why != "" {
				what += ": " + strings.ReplaceAll(strings.ReplaceAll(e.Why, "\n", " "), "|", "/")
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", e.Name, what, names(e.About))
		}
		b.WriteString("\n")
	}
	table("Technique", c.Techniques)
	table("Scenario", c.Scenarios)
	fmt.Fprintf(&b, "Said during the control, with no attack: %s\n", names(c.Noise))
	if err := os.WriteFile(base+".md", []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// guest makes the machine ready: the file systems the tools read, and the
// addresses of the two ends on the loopback device.
func guest(t *testing.T) {
	t.Helper()
	for _, m := range []struct{ kind, at, inside string }{
		{"bpf", "/sys/fs/bpf", ""},
		{"tracefs", "/sys/kernel/tracing", "events"},
	} {
		var fs unix.Statfs_t
		mounted := unix.Statfs(m.at, &fs) == nil && fs.Type == unix.BPF_FS_MAGIC
		if m.inside != "" {
			_, err := os.Stat(filepath.Join(m.at, m.inside))
			mounted = err == nil
		}
		if !mounted {
			if err := unix.Mount(m.kind, m.at, m.kind, 0, ""); err != nil {
				t.Fatalf("mount %s: %v", m.at, err)
			}
		}
	}
	var fs unix.Statfs_t
	if unix.Statfs(cgroups, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		if err := unix.Mount("cgroup2", cgroups, "cgroup2", 0, ""); err != nil {
			t.Fatalf("mount %s: %v", cgroups, err)
		}
	}
	ip := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "set", "lo", "up")
	ip("address", "add", compareHost4+"/32", "dev", "lo")
	t.Cleanup(func() { ip("address", "del", compareHost4+"/32", "dev", "lo") })
	ip("address", "add", compareHost6+"/128", "dev", "lo", "nodad")
	t.Cleanup(func() { ip("address", "del", compareHost6+"/128", "dev", "lo") })
}

// control runs what the harness does with no attack in it: a script started as
// a technique is, that only waits, and the same pause.
func (c *comparison) control(t *testing.T, l *lab, w watcher) {
	t.Helper()
	w.settle(t)
	mark := w.mark()
	members := map[int]bool{}
	for range 3 {
		a := l.start(t, &Technique{Name: "control"}, compareHost4, 1)
		fam := follow(a.cmd.Process.Pid, newGroup(t))
		time.Sleep(patience)
		maps.Copy(members, fam.members())
		a.end()
	}
	w.settle(t)
	// What is about the script itself, or its container, is told apart from
	// what is about the rest of the machine, such as the container engine.
	mine, rest := attribute(w.since(mark), members, 0, 0, l.image != "")
	c.Noise = sum(mine)
	for i := range c.Noise {
		c.Noise[i].AnyProgram = c.Noise[i].Kind != kindLog
	}
	c.Noise = append(c.Noise, sum(rest)...)
}

// technique runs one technique next to the tool.
func (c *comparison) technique(t *testing.T, l *lab, w watcher, tech *Technique) {
	e := entry{Name: tech.Name, Outcome: outNotRun}
	defer func() {
		c.Techniques = append(c.Techniques, e)
		c.write(t)
	}()
	if l.image == "" {
		for _, tool := range tech.Needs {
			if _, err := exec.LookPath(tool); err != nil {
				e.Why = tool + " is not installed"
				t.Skip(e.Why)
			}
		}
	}
	w.settle(t)
	mark := w.mark()

	// The processes are followed from the moment the script starts.
	var fam *family
	group := newGroup(t)
	l.started = func(pid int) {
		// Moved right after it starts: what it starts before that is found
		// through /proc. A container has a group of its own.
		if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o600); err != nil && !errors.Is(err, syscall.ESRCH) {
			t.Errorf("move the script into its control group: %v", err)
		}
		fam = follow(pid, group)
	}
	port, a, answered, heard, err := l.meet(t, tech)
	if errors.Is(err, errNoLoopback) {
		e.Why = err.Error()
		t.Skip(e.Why)
	}
	if err == nil && !answered {
		err = a.gaveUp()
	}
	if answered {
		time.Sleep(patience)
	}
	members := fam.members()
	printed := a.end()
	w.settle(t)
	if errors.Is(err, errNotPossible) || errors.Is(err, errNotInstalled) {
		e.Why = err.Error()
		t.Skipf("%s: %s", e.Why, printed)
	}
	if !answered {
		e.Why = "the shell did not work"
		t.Errorf("the technique did not give a working shell here (%v)\nthe shell said: %q\nthe script printed: %q", err, heard, printed)
		return
	}
	// The pid of a container technique is that of the client of the runtime,
	// which the shell does not descend from.
	mine, loose := attribute(w.since(mark), members, a.cmd.Process.Pid, port, l.image != "")
	c.fill(&e, mine, loose, outMissed)
	t.Logf("%s: %s %s", tech.Name, e.Outcome, names(e.About))
}

// scenario runs one benign scenario next to the tool, as the benign suite does.
func (c *comparison) scenario(t *testing.T, l *lab, w watcher, sc *Scenario) {
	e := entry{Name: sc.Name, Outcome: outNotRun}
	defer func() {
		c.Scenarios = append(c.Scenarios, e)
		c.write(t)
	}()
	for _, tool := range sc.Needs {
		if _, ok := find(tool); !ok {
			e.Why = tool + " is not installed"
			t.Skip(e.Why)
		}
	}
	output, err := os.CreateTemp(t.TempDir(), "output-")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	w.settle(t)
	mark := w.mark()

	cmd := exec.Command("/bin/sh", filepath.Join(l.dir, sc.Name+".sh"))
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=" + benignPath, "HOME=" + l.home, "LANG=C", "BENIGN_IMAGE=" + l.image}
	// Born inside its control group, so that nothing it starts is outside.
	group := newGroup(t)
	dir, err := os.Open(group)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", sc.Name, err)
	}
	fam := follow(cmd.Process.Pid, group)
	gone := make(chan error, 1)
	go func() { gone <- cmd.Wait() }()
	select {
	case err = <-gone:
	case <-time.After(span):
		err = errors.New("it did not end in time")
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	members := fam.members()
	w.settle(t)

	printed, _ := os.ReadFile(output.Name())
	if len(printed) > 600 {
		printed = printed[len(printed)-600:]
	}
	var status *exec.ExitError
	switch {
	case errors.As(err, &status) && status.ExitCode() == notPossible:
		e.Why = errNotPossible.Error()
		t.Skipf("%s: %s", e.Why, printed)
	case err != nil:
		e.Why = "the scenario did not work"
		t.Errorf("the scenario did not work: %v\nit printed: %q", err, printed)
		return
	}
	// A scenario with containers leaves them to the runtime to start.
	mine, loose := attribute(w.since(mark), members, cmd.Process.Pid, 0, slices.Contains(sc.Needs, "docker"))
	c.fill(&e, mine, loose, outSilent)
	t.Logf("%s: %s %s", sc.Name, e.Outcome, names(e.About))
}

// TestCompare runs the corpus and the benign suite next to the tool named in
// the environment. It does not judge the tool: it fails only when the harness
// or a case does not work.
func TestCompare(t *testing.T) {
	name := os.Getenv(compareEnv)
	if name == "" {
		t.Skipf("set %s to the tool to compare; see `make compare`", compareEnv)
	}
	requireKernel(t)
	config := os.Getenv(compareConfigEnv)
	if config == "" {
		config = asShipped
	}
	if config != asShipped && config != closest {
		t.Fatalf("%s is %q, want %s or %s", compareConfigEnv, config, asShipped, closest)
	}
	list, err := All()
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	scripts := scenarioScripts(t, scenarios)
	// The benign suite is moved to the same address as the techniques, or the
	// rules about the network would not look at it.
	for file, script := range scripts {
		scripts[file] = bytes.ReplaceAll(script, []byte("127.0.0.1"), []byte(compareHost4))
	}
	for i := range list {
		scripts[list[i].Name+".sh"] = list[i].Script
	}
	scripts["control.sh"] = []byte("#!/bin/sh\nsleep 1\nexec sleep 300\n")

	guest(t)
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	c := &comparison{Tool: name, Config: config, Kernel: unix.ByteSliceToString(uts.Release[:]),
		Image: os.Getenv(imageEnv), Address: compareHost4 + " and " + compareHost6}

	var l *lab
	var w watcher
	if name == "shellwatch" {
		if config != asShipped {
			t.Fatal("shellwatch is only run as it ships")
		}
		l = open(t, detect.Options{}, scripts)
		w, c.Version = sensor{l}, "shellwatch of this tree"
	} else {
		dir, err := filepath.Abs(os.Getenv(compareDirEnv))
		if err != nil || os.Getenv(compareDirEnv) == "" {
			t.Fatalf("set %s to the directory of fetch.sh", compareDirEnv)
		}
		l = prepare(t, scripts)
		s := spec(t, name, config, dir, t.TempDir())
		version, err := exec.Command(s.version[0], s.version[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("ask its version: %v: %s", err, version)
		}
		for _, line := range strings.Split(string(version), "\n") {
			if strings.Contains(strings.ToLower(line), "version") && !strings.HasPrefix(line, "{") {
				// Falco starts the line with the time.
				if at := strings.Index(line, "Falco version"); at > 0 {
					line = line[at:]
				}
				c.Version = strings.TrimSpace(line)
				break
			}
		}
		logs := filepath.Join(t.TempDir(), "log")
		if base := os.Getenv(compareReportEnv); base != "" {
			logs = base + ".log"
		}
		w = startTool(t, s, compareHost4, logs)
	}
	l.host4, l.host6 = compareHost4, compareHost6

	t.Run("control", func(t *testing.T) { c.control(t, l, w) })
	t.Run("techniques", func(t *testing.T) {
		for i := range list {
			tech := &list[i]
			t.Run(tech.Name, func(t *testing.T) { c.technique(t, l, w, tech) })
		}
	})
	t.Run("benign", func(t *testing.T) {
		for i := range scenarios {
			sc := &scenarios[i]
			t.Run(sc.Name, func(t *testing.T) { c.scenario(t, l, w, sc) })
		}
	})
}
