//go:build linux && (amd64 || arm64)

/*
 * @file compare_tools_test.go
 * @brief The tools of the comparison: how each one is started in each configuration, what shows that it is
 *        watching, and how what it prints is read.
 * @author Santiago Caicedo
 */

package corpus

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The configurations every tool is run in.
const (
	// asShipped is what the tool has on without anybody touching it.
	asShipped = "default"
	// closest is the nearest the tool already has to a detection of reverse
	// shells, switched on.
	closest = "closest"
)

// The kinds of things a tool says about a process.
const (
	// kindAlert is something the tool itself presents as a finding: a rule of
	// Falco, a signature of Tracee, an alert of shellwatch.
	kindAlert = "alert"
	// kindPolicy is an event a TracingPolicy of Tetragon asked for. Tetragon
	// gives it no verdict and no severity.
	kindPolicy = "policy"
	// kindLog is a plain record that something happened.
	kindLog = "log"
)

// finding is one thing a tool said.
type finding struct {
	Kind    string `json:"kind"`
	Rule    string `json:"rule"`
	Process string `json:"process"`
	PID     int    `json:"pid"`
	// Parents are the ancestors the tool named, the closest first.
	Parents   []int  `json:"parents,omitempty"`
	Session   int    `json:"session,omitempty"`
	Ports     []int  `json:"ports,omitempty"`
	Container string `json:"container,omitempty"`
}

// canary is something harmless the harness does and the tool must report: it
// shows that the tool is watching, and that everything before it was read.
type canary struct {
	// name says what the tool is expected to report.
	name string
	// command is the program run, given the address and the port of a
	// listener when network is set.
	command func(host string, port int) []string
	network bool
	// listen is the port of the listener, or 0 for any.
	listen int
	// rule is the rule or the policy that must report it. Empty accepts
	// anything about the process of the canary.
	rule string
}

// toolSpec is how one tool is run.
type toolSpec struct {
	// argv is the command line, and output the file its findings are written
	// to; empty means its standard output.
	argv    []string
	output  string
	version []string
	// barrier is the canary run before and after every case, and ready the
	// further ones that must be seen once, when the tool starts.
	barrier canary
	ready   []canary
	parse   func(line []byte) (finding, bool)
}

// run makes a canary that only runs a program.
func run(name string, argv ...string) canary {
	return canary{name: name, command: func(string, int) []string { return argv }}
}

// connects makes a canary that opens a TCP connection to a listener of the
// harness and closes it.
func connects(name, rule string, listen int) canary {
	return canary{name: name, rule: rule, network: true, listen: listen, command: func(host string, port int) []string {
		return []string{"python3", "-c", "import socket,sys,time;s=socket.create_connection((sys.argv[1],int(sys.argv[2])),3);time.sleep(.2);s.close()", host, strconv.Itoa(port)}
	}}
}

// settings reads a file of test/corpus/compare: one entry per line, without
// the comments.
func settings(t *testing.T, name string) []string {
	t.Helper()
	file, err := os.Open(filepath.Join("compare", name))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var list []string
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			list = append(list, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

// spec returns how to run a tool in a configuration. tools is the directory
// fetch.sh filled, and work one the harness may write in.
func spec(t *testing.T, name, config, tools, work string) toolSpec {
	t.Helper()
	switch name {
	case "falco":
		return falcoSpec(t, config, filepath.Join(tools, "falco"), work)
	case "tetragon":
		return tetragonSpec(t, config, filepath.Join(tools, "tetragon"), work)
	case "tracee":
		return traceeSpec(t, filepath.Join(tools, "tracee"), work)
	}
	t.Fatalf("there is no tool %q: falco, tetragon, tracee or shellwatch", name)
	return toolSpec{}
}

// falcoSpec runs Falco with the configuration of its archive. The changes that
// do not decide what it detects are the paths, the output as JSON and more
// fields in each alert, to tell which process an alert is about.
func falcoSpec(t *testing.T, config, dir, work string) toolSpec {
	t.Helper()
	etc := filepath.Join(dir, "etc", "falco")
	data, err := os.ReadFile(filepath.Join(etc, "falco.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const suggested = "  - suggested_output: true\n"
	const fields = "  - extra_fields: [proc.pid, proc.ppid, proc.sid, proc.name, \"proc.apid[2]\", \"proc.apid[3]\", \"proc.apid[4]\", \"proc.apid[5]\", fd.lport, fd.rport, container.id, container.name]\n"
	yaml := string(data)
	if !strings.Contains(yaml, suggested) {
		t.Fatal("falco.yaml has no append_output to add fields to")
	}
	yaml = strings.Replace(yaml, suggested, suggested+fields, 1)
	yaml = strings.ReplaceAll(yaml, "/etc/falco/", etc+"/")
	yaml = strings.Replace(yaml, "library_path: libcontainer.so", "library_path: \""+filepath.Join(dir, "usr/share/falco/plugins/libcontainer.so")+"\"", 1)
	file := filepath.Join(work, "falco.yaml")
	if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	s := toolSpec{
		argv:    []string{filepath.Join(dir, "usr/bin/falco"), "-c", file, "-o", "json_output=true"},
		version: []string{filepath.Join(dir, "usr/bin/falco"), "--version", "-c", file},
		barrier: run("Read sensitive file untrusted", "cat", "/etc/pam.d/other"),
		parse:   parseFalco,
	}
	if config == closest {
		local, err := filepath.Abs(filepath.Join("compare", "falco-closest.rules.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, rules := range []string{
			filepath.Join(etc, "falco_rules.yaml"),
			filepath.Join(dir, "extra-rules", "falco-incubating_rules.yaml"),
			filepath.Join(dir, "extra-rules", "falco-sandbox_rules.yaml"),
			local,
		} {
			s.argv = append(s.argv, "-r", rules)
		}
		for _, option := range settings(t, "falco-closest.options") {
			s.argv = append(s.argv, "-o", option)
		}
		// A rule the files leave disabled: seeing it shows they were all
		// switched on.
		s.ready = []canary{connects("a rule that is disabled as shipped", "Interpreted procs outbound network activity", 0)}
	}
	return s
}

// tetragonSpec runs Tetragon as its archive does, writing its events to a file.
func tetragonSpec(t *testing.T, config, dir, work string) toolSpec {
	t.Helper()
	program := filepath.Join(dir, "usr/local/bin/tetragon")
	output := filepath.Join(work, "tetragon.log")
	s := toolSpec{
		argv: []string{program, "--bpf-lib", filepath.Join(dir, "usr/local/lib/tetragon/bpf"), "--export-filename", output,
			"--server-address", "", "--gops-address", "", "--bpf-dir", "tetragon"},
		output:  output,
		version: []string{filepath.Join(dir, "usr/local/bin/tetra"), "version"},
		barrier: run("the execution of a program", "true", "canary"),
		parse:   parseTetragon,
	}
	if config == closest {
		policies := filepath.Join(work, "policies")
		if err := os.MkdirAll(policies, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range settings(t, "tetragon-closest.policies") {
			data, err := os.ReadFile(filepath.Join(dir, "policies", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(policies, name+".yaml"), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s.argv = append(s.argv, "--tracing-policy-dir", policies)
		// One per policy. The example about listening only reports two ports.
		s.ready = []canary{
			connects("the policy of tcp-connect", "connect", 0),
			connects("the policy of tcp-accept", "accept", 0),
			connects("the policy of security-socket-connect", "security-socket-connect", 0),
			connects("the policy of tcp-listen", "tcp-listen", 1337),
		}
	}
	return s
}

// traceeSpec runs the Tracee of the official image, with the loader and the
// libraries of the image. Both configurations are the same; see
// compare/tracee.events.
func traceeSpec(t *testing.T, dir, work string) toolSpec {
	t.Helper()
	loader := []string{filepath.Join(dir, "lib/ld-musl-x86_64.so.1"), "--library-path",
		filepath.Join(dir, "lib") + ":" + filepath.Join(dir, "usr/lib"), filepath.Join(dir, "tracee/tracee")}
	argv := append(slices.Clone(loader), "--install-path", filepath.Join(work, "tracee"),
		"--signatures-dir", filepath.Join(dir, "tracee/signatures"), "--output", "json", "--output", "option:parse-arguments",
		"--events", strings.Join(settings(t, "tracee.events"), ","))
	return toolSpec{
		argv:    argv,
		version: append(slices.Clone(loader), "version"),
		barrier: run("the signature aslr_inspection", "cat", "/proc/sys/kernel/randomize_va_space"),
		// The signature about reverse shells itself must be loaded: the
		// canary puts a connection on its standard input.
		ready: []canary{{name: "the signature stdio_over_socket", rule: "stdio_over_socket", network: true, command: func(host string, port int) []string {
			return []string{"python3", "-c", "import os,socket,sys,time;s=socket.create_connection((sys.argv[1],int(sys.argv[2])),3);os.dup2(s.fileno(),0);time.sleep(.2)", host, strconv.Itoa(port)}
		}}},
		parse: parseTracee,
	}
}

// number reads a number from what JSON gave, whether it came as a number or as
// text.
func number(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// parseFalco reads an alert of Falco.
func parseFalco(line []byte) (finding, bool) {
	var raw struct {
		Rule   string         `json:"rule"`
		Fields map[string]any `json:"output_fields"`
	}
	if json.Unmarshal(line, &raw) != nil || raw.Rule == "" {
		return finding{}, false
	}
	f := finding{Kind: kindAlert, Rule: raw.Rule, PID: number(raw.Fields["proc.pid"]), Session: number(raw.Fields["proc.sid"])}
	f.Process, _ = raw.Fields["proc.name"].(string)
	for _, key := range []string{"proc.ppid", "proc.apid[2]", "proc.apid[3]", "proc.apid[4]", "proc.apid[5]"} {
		if pid := number(raw.Fields[key]); pid > 1 {
			f.Parents = append(f.Parents, pid)
		}
	}
	for _, key := range []string{"fd.lport", "fd.rport"} {
		if port := number(raw.Fields[key]); port > 0 {
			f.Ports = append(f.Ports, port)
		}
	}
	if id, _ := raw.Fields["container.id"].(string); id != "host" {
		f.Container = id
	}
	return f, true
}

// ports collects, at any depth, the values of the keys that hold a port.
func ports(v any, keys []string, into []int) []int {
	switch x := v.(type) {
	case map[string]any:
		for key, value := range x {
			if slices.Contains(keys, key) {
				if port := number(value); port > 0 && !slices.Contains(into, port) {
					into = append(into, port)
				}
			}
			into = ports(value, keys, into)
		}
	case []any:
		for _, value := range x {
			into = ports(value, keys, into)
		}
	}
	return into
}

// parseTetragon reads an event of Tetragon.
func parseTetragon(line []byte) (finding, bool) {
	type process struct {
		PID    int    `json:"pid"`
		Binary string `json:"binary"`
		Docker string `json:"docker"`
	}
	type event struct {
		Process  process `json:"process"`
		Parent   process `json:"parent"`
		Function string  `json:"function_name"`
		Policy   string  `json:"policy_name"`
		Args     []any   `json:"args"`
		Return   any     `json:"return"`
	}
	var raw struct {
		Exec   *event `json:"process_exec"`
		Kprobe *event `json:"process_kprobe"`
	}
	if json.Unmarshal(line, &raw) != nil {
		return finding{}, false
	}
	var e *event
	f := finding{}
	switch {
	case raw.Kprobe != nil:
		e = raw.Kprobe
		// The policy and the function: one policy watches several, and its
		// name alone does not say which of them the event is.
		f.Kind, f.Rule = kindPolicy, e.Policy+"/"+e.Function
		keys := []string{"sport", "dport", "port"}
		f.Ports = ports(e.Args, keys, ports(e.Return, keys, nil))
	case raw.Exec != nil:
		e = raw.Exec
		f.Kind, f.Rule = kindLog, "process_exec"
	default:
		return f, false
	}
	f.PID, f.Process, f.Container = e.Process.PID, filepath.Base(e.Process.Binary), e.Process.Docker
	if e.Parent.PID > 1 {
		f.Parents = []int{e.Parent.PID}
	}
	return f, true
}

// parseTracee reads an event of Tracee. One with metadata comes from a
// signature; the others are records.
func parseTracee(line []byte) (finding, bool) {
	var raw struct {
		Event     string          `json:"eventName"`
		Process   string          `json:"processName"`
		PID       int             `json:"hostProcessId"`
		Parent    int             `json:"hostParentProcessId"`
		Container string          `json:"containerId"`
		Args      []any           `json:"args"`
		Metadata  json.RawMessage `json:"metadata"`
	}
	if json.Unmarshal(line, &raw) != nil || raw.Event == "" {
		return finding{}, false
	}
	f := finding{Kind: kindLog, Rule: raw.Event, Process: raw.Process, PID: raw.PID, Container: raw.Container}
	if len(raw.Metadata) > 0 && string(raw.Metadata) != "null" {
		f.Kind = kindAlert
	}
	if raw.Parent > 1 {
		f.Parents = []int{raw.Parent}
	}
	f.Ports = ports(raw.Args, []string{"sin_port", "sin6_port"}, nil)
	for _, arg := range raw.Args {
		if a, ok := arg.(map[string]any); ok && a["name"] == "Port" {
			if port := number(a["value"]); port > 0 && !slices.Contains(f.Ports, port) {
				f.Ports = append(f.Ports, port)
			}
		}
	}
	return f, true
}
