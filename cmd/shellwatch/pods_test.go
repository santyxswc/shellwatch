/*
 * @file pods_test.go
 * @brief Tests of the command line on a node of Kubernetes: the pod in the alerts, the names in a recording,
 *        and the two settings of a sensor that runs in a container.
 * @author Santiago Caicedo
 */

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/ebpfsource"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// The pod of the tests and the id of its container.
const testPodUID = "0a1b2c3d-1111-2222-3333-444455556666"

var testContainerID = strings.Repeat("3f2a9c1d", 8)

// fakeNode is a node with one pod and one container.
type fakeNode struct{}

// Pod knows the pod of the tests.
func (fakeNode) Pod(uid string) (namespace, name string, found bool) {
	if uid != testPodUID {
		return "", "", false
	}
	return "shop", "web-7c9d", true
}

// Container knows the container of the tests.
func (fakeNode) Container(uid, namespace, name, containerID string) (string, bool) {
	if uid != testPodUID || namespace != "shop" || name != "web-7c9d" || containerID != testContainerID {
		return "", false
	}
	return "app", true
}

// shellInAPod returns a fake source in which a shell in a container of a pod
// has the network as its standard input.
func shellInAPod() *fakeLive {
	src := networkShells()
	src.events = src.events[:1]
	src.events[0].Exec.CgroupID = 7
	group := domain.Event{Kind: domain.KindCgroup, Time: src.events[0].Time, Cgroup: &domain.Cgroup{
		ID: 7, Path: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + strings.ReplaceAll(testPodUID, "-", "_") +
			".slice/cri-containerd-" + testContainerID + ".scope",
	}}
	src.events = append([]domain.Event{group}, src.events...)
	return src
}

// refusalInAPod returns a fake source in which a program in a container of a
// pod asks for a shell on a connection, and is refused.
func refusalInAPod() *fakeLive {
	src := shellInAPod()
	// What ran in the pod before was no shell and had no connection.
	server := src.events[1].Exec
	server.Stdio[0] = domain.Descriptor{}
	asker := server.Process
	asker.Stdio[0] = domain.Descriptor{Mode: 0o140777, Sock: domain.Socket{Family: domain.AFInet}}
	src.events = append(src.events, domain.Event{
		Kind: domain.KindRefused, Time: src.events[1].Time,
		Refused: &domain.Refused{Process: asker, Filename: "/bin/sh", Name: "sh", Asker: "node", ByFile: true},
	})
	return src
}

// onANode returns dependencies that serve src as the kernel of a node.
func onANode(src *fakeLive) deps {
	d := testDeps(src)
	d.pods = fakeNode{}
	return d
}

func TestRunNamesThePodOfAnAlert(t *testing.T) {
	const pod = ` container=3f2a9c1d3f2a namespace="shop" pod="web-7c9d" container_name="app" why=`

	code, stdout, stderr := invoke(onANode(shellInAPod()), "run")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, " alert ") || !strings.Contains(stdout, pod) {
		t.Errorf("text output: %q\nwant an alert with %q", stdout, pod)
	}
	// The event that says the names is not one of the kernel, and is not
	// counted as one.
	if want := "shellwatch run: 2 event(s), 1 alert(s) in 1 incident(s)\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}

	_, stdout, _ = invoke(onANode(shellInAPod()), "run", "-output", "ecs")
	line := objects(t, stdout)[0]
	container, _ := json.Marshal(line["container"])
	orchestrator, _ := json.Marshal(line["orchestrator"])
	if string(container) != `{"id":"`+testContainerID+`","name":"app"}` ||
		string(orchestrator) != `{"namespace":"shop","resource":{"id":"`+testPodUID+`","name":"web-7c9d","type":"pod"},"type":"kubernetes"}` {
		t.Errorf("ecs output: container %s, orchestrator %s", container, orchestrator)
	}

	_, stdout, _ = invoke(onANode(shellInAPod()), "run", "-output", "ocsf")
	line = objects(t, stdout)[0]
	evidences, _ := line["evidences"].([]any)
	subject, _ := evidences[0].(map[string]any)
	container, _ = json.Marshal(subject["container"])
	if want := `{"name":"app","orchestrator":"kubernetes","pod_uuid":"` + testPodUID + `","uid":"` + testContainerID + `"}`; string(container) != want {
		t.Errorf("ocsf output: container %s, want %s", container, want)
	}
}

// A refusal is about a process that goes on running where it ran: the alert
// says its pod, in the three outputs.
func TestRunNamesThePodOfARefusal(t *testing.T) {
	refusing := func(t *testing.T) deps {
		t.Helper()
		src := refusalInAPod()
		d := onANode(src)
		d.openBlocking = func(ebpfsource.Block) (liveSource, error) { return src, nil }
		return d
	}

	code, stdout, stderr := invoke(refusing(t), "run", "-block")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	const pod = ` container=3f2a9c1d3f2a namespace="shop" pod="web-7c9d" container_name="app" `
	if strings.Count(stdout, " alert ") != 1 || !strings.Contains(stdout, pod) || !strings.Contains(stdout, `refused="/bin/sh"`) {
		t.Errorf("text output: %q\nwant one alert about a refusal with %q", stdout, pod)
	}

	_, stdout, _ = invoke(refusing(t), "run", "-block", "-output", "ecs")
	line := objects(t, stdout)[0]
	event, _ := line["event"].(map[string]any)
	types, _ := json.Marshal(event["type"])
	container, _ := json.Marshal(line["container"])
	orchestrator, _ := json.Marshal(line["orchestrator"])
	if string(types) != `["denied"]` || string(container) != `{"id":"`+testContainerID+`","name":"app"}` ||
		string(orchestrator) != `{"namespace":"shop","resource":{"id":"`+testPodUID+`","name":"web-7c9d","type":"pod"},"type":"kubernetes"}` {
		t.Errorf("ecs output: type %s, container %s, orchestrator %s", types, container, orchestrator)
	}

	_, stdout, _ = invoke(refusing(t), "run", "-block", "-output", "ocsf")
	line = objects(t, stdout)[0]
	evidences, _ := line["evidences"].([]any)
	subject, _ := evidences[0].(map[string]any)
	container, _ = json.Marshal(subject["container"])
	unmapped, _ := line["unmapped"].(map[string]any)
	orchestrator, _ = json.Marshal(unmapped["orchestrator"])
	if line["disposition_id"] != float64(2) ||
		string(container) != `{"name":"app","orchestrator":"kubernetes","pod_uuid":"`+testPodUID+`","uid":"`+testContainerID+`"}` ||
		string(orchestrator) != `{"namespace":"shop","resource":{"name":"web-7c9d"}}` {
		t.Errorf("ocsf output: disposition %v, container %s, orchestrator %s", line["disposition_id"], container, orchestrator)
	}
}

// With the names learned at the refusal itself: the program that asked was
// seen before its pod had a directory on the node.
func TestRunNamesThePodThatIsFirstKnownAtARefusal(t *testing.T) {
	src := refusalInAPod()
	// The node is asked again a second after the first time, by the clock of the events.
	src.events[2].BootNs = src.events[1].BootNs + uint64(2*time.Second)
	d := testDeps(src)
	d.openBlocking = func(ebpfsource.Block) (liveSource, error) { return src, nil }
	d.pods = &lateNode{}
	code, stdout, stderr := invoke(d, "run", "-block", "-show", "pod,refused")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], ` pod cgroup=7 namespace="shop" pod="web-7c9d"`) ||
		!strings.Contains(lines[1], " refused ") || !strings.Contains(lines[2], ` namespace="shop" pod="web-7c9d" container_name="app" `) {
		t.Errorf("text output: %q\nwant the names, the refusal and an alert with the pod", stdout)
	}
}

// lateNode is a node that knows the pod of the tests from the second question on.
type lateNode struct {
	fakeNode
	asked int
}

// Pod knows nothing the first time.
func (n *lateNode) Pod(uid string) (namespace, name string, found bool) {
	if n.asked++; n.asked == 1 {
		return "", "", false
	}
	return n.fakeNode.Pod(uid)
}

func TestRunShowsTheEventOfThePodWhenAsked(t *testing.T) {
	_, stdout, _ := invoke(onANode(shellInAPod()), "run", "-show", "pod,exec")
	kinds := linesOfKinds(stdout, "pod", "exec", "alert")
	lines := strings.Split(strings.TrimSuffix(kinds, "\n"), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], ` pod cgroup=7 namespace="shop" pod="web-7c9d" container_name="app"`) ||
		!strings.Contains(lines[1], " exec ") || !strings.Contains(lines[2], " alert ") {
		t.Errorf("the names, the execution and the alert, in that order, were wanted:\n%s", stdout)
	}
}

func TestOffANodeTheSameShellHasTheUIDOfItsPodAndNoNames(t *testing.T) {
	// testDeps has nobody to ask, as a replay.
	code, stdout, stderr := invoke(testDeps(shellInAPod()), "run", "-show", "all")
	if code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, " pod cgroup=") || strings.Contains(stdout, "namespace=") {
		t.Errorf("names with nobody to ask:\n%s", stdout)
	}
	if want := ` container=3f2a9c1d3f2a pod_uid="` + testPodUID + `" why=`; !strings.Contains(stdout, want) {
		t.Errorf("output:\n%s\nwant an alert with %q", stdout, want)
	}
}

// A recording is replayed on a machine that has no pods and nobody to ask.
// The names are in it, so the alert is the same one.
func TestARecordingOfANodeReplaysToTheSameAlertAnywhere(t *testing.T) {
	_, live, _ := invoke(onANode(shellInAPod()), "run")

	for _, args := range [][]string{{"record", "-o", "-"}, {"run", "-output", "jsonl"}} {
		t.Run(args[0], func(t *testing.T) {
			code, recording, stderr := invoke(onANode(shellInAPod()), args...)
			if code != exitOK {
				t.Fatalf("exit code = %d, stderr: %s", code, stderr)
			}
			var kinds []string
			for _, line := range objects(t, recording) {
				kinds = append(kinds, line["kind"].(string))
			}
			if want := []string{"cgroup", "pod", "exec"}; !slices.Equal(kinds, want) {
				t.Fatalf("the recording has %q, want %q", kinds, want)
			}
			file := filepath.Join(t.TempDir(), "node.jsonl")
			if err := os.WriteFile(file, []byte(recording), 0o600); err != nil {
				t.Fatal(err)
			}
			code, replayed, stderr := invoke(testDeps(&fakeLive{end: io.EOF}), "replay", file)
			if code != exitOK {
				t.Fatalf("replay: exit code = %d, stderr: %s", code, stderr)
			}
			if replayed != live || !strings.Contains(replayed, `pod="web-7c9d"`) {
				t.Errorf("the replay says\n%s\nand the run said\n%s", replayed, live)
			}
		})
	}
}

func TestRunBecomesTheUserItIsToldBeforeItGivesUpItsPrivileges(t *testing.T) {
	src := twoEvents()
	d := testDeps(src)
	d.become = func(id uint32) error {
		src.calls = append(src.calls, "become")
		if id != 62871 {
			t.Errorf("become user %d, want 62871", id)
		}
		return nil
	}
	if code, _, stderr := invoke(d, "run", "-user", "62871"); code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr)
	}
	if want := []string{"become", "give up", "ready", "next", "next", "next"}; !slices.Equal(src.calls, want) {
		t.Errorf("calls = %q, want %q", src.calls, want)
	}
}

func TestRunStaysTheUserItIsWhenNotTold(t *testing.T) {
	for _, args := range [][]string{{"run"}, {"run", "-user", "0"}, {"record", "-o", "-"}} {
		src := twoEvents()
		d := testDeps(src)
		d.become = func(uint32) error {
			t.Errorf("%q changed the user", args)
			return nil
		}
		if code, _, stderr := invoke(d, args...); code != exitOK {
			t.Fatalf("%q: exit code = %d, stderr: %s", args, code, stderr)
		}
	}
}

func TestARunThatCannotBecomeTheUserReadsNothing(t *testing.T) {
	src := twoEvents()
	d := testDeps(src)
	d.become = func(uint32) error { return errors.New("become user 62871: operation not permitted") }
	code, stdout, stderr := invoke(d, "run", "-user", "62871")
	if want := "shellwatch run: become user 62871: operation not permitted\n"; code != exitError || stderr != want {
		t.Errorf("exit code = %d, stderr = %q, want %d and %q", code, stderr, exitError, want)
	}
	// It does not go on as root with its privileges given up: it was told to
	// be somebody else.
	if stdout != "" || len(src.calls) != 0 || !src.closed {
		t.Errorf("stdout = %q, calls = %q (closed: %t), want nothing done", stdout, src.calls, src.closed)
	}
}

func TestRunRefusesAUserThatIsNone(t *testing.T) {
	for _, value := range []string{"4294967295", "4294967296", "-1", "nobody"} {
		src := twoEvents()
		code, _, stderr := invoke(testDeps(src), "run", "-user", value)
		if code != exitUsage || stderr == "" || len(src.calls) != 0 {
			t.Errorf("-user %s: exit code = %d, stderr = %q, calls = %q; want a usage error and nothing done", value, code, stderr, src.calls)
		}
	}
}

func TestRunWritesTheNameOfTheMachineItIsGiven(t *testing.T) {
	for _, format := range []string{"ecs", "ocsf"} {
		_, stdout, _ := invoke(testDeps(networkShells()), "run", "-output", format, "-hostname", "node-7")
		line := objects(t, stdout)[0]
		host, _ := line["host"].(map[string]any)
		if format == "ocsf" {
			host, _ = line["device"].(map[string]any)
		}
		if host["hostname"] != "node-7" {
			t.Errorf("%s output: the machine is %v, want node-7", format, host["hostname"])
		}
	}
	// Without it, the name is the one that the process sees.
	_, stdout, _ := invoke(testDeps(networkShells()), "run", "-output", "ecs")
	if host, _ := objects(t, stdout)[0]["host"].(map[string]any); host["hostname"] != "lab-01" {
		t.Errorf("the machine is %v, want lab-01", host["hostname"])
	}
}
