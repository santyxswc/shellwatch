//go:build linux && (amd64 || arm64)

/*
 * @file container_kernel_test.go
 * @brief Integration test with a real container: a process started by Docker must be tied to its container and
 *        traced back to the first process of the machine. It needs a Docker daemon, so it runs on the CI runner
 *        and skips itself in the virtual machines of the kernel matrix.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// dockerTestsEnv turns on the tests that start a container.
const dockerTestsEnv = "SHELLWATCH_DOCKER_TESTS"

// testImage is a small public image, named by digest so that what runs in the
// test does not change under it. It is busybox 1.37.0.
const testImage = "busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

func TestProcessInAContainerIsTiedToIt(t *testing.T) {
	requireKernel(t)
	if os.Getenv(dockerTestsEnv) == "" {
		t.Skipf("needs a Docker daemon; set %s=1", dockerTestsEnv)
	}
	docker := program(t, "docker")
	// Fetched before the sensor starts, to keep the download out of the test.
	if out, err := exec.Command(docker, "pull", "-q", testImage).CombinedOutput(); err != nil {
		t.Fatalf("pull %s: %v\n%s", testImage, err, out)
	}

	r := record(t, Options{})

	const marker = "shellwatch-container-test"
	cidFile := filepath.Join(t.TempDir(), "cid")
	out, err := exec.Command(docker, "run", "--rm", "--cidfile", cidFile, testImage, "/bin/echo", marker).CombinedOutput()
	if err != nil {
		t.Fatalf("run a container: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(cidFile)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(raw))

	inside := r.wait("the program run inside the container", func(ev domain.Event) bool {
		return ev.Kind == domain.KindExec && ev.Exec.Filename == "/bin/echo" && slices.Contains(ev.Exec.Args, marker)
	})

	// The table is asked at the moment of the execution, as a detection would.
	table := proctable.New(proctable.Options{})
	var line []proctable.Entry
	for _, ev := range r.seen {
		table.Apply(ev)
		if ev.Kind == domain.KindExec && ev.Exec.Key == inside.Exec.Key && ev.BootNs == inside.BootNs {
			line = table.Lineage(ev.Exec.Key)
			break
		}
	}
	if len(line) == 0 {
		t.Fatal("the process is not in the table at the moment it runs the program")
	}
	names := make([]string, len(line))
	for i, e := range line {
		names[i] = e.Comm
	}

	self := line[0]
	if self.ContainerID != id {
		t.Errorf("ContainerID = %q in group %q, want %q", self.ContainerID, self.Cgroup, id)
	}
	// Docker's shim is what starts the processes of a container.
	if !slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, "containerd-shim") }) {
		t.Errorf("lineage %q does not go through the shim of the container runtime", names)
	}
	// Its ancestors were running before the sensor started: the chain must
	// still reach the first process of the machine.
	if first := line[len(line)-1]; first.Key.PID != 1 || !first.Parent.IsZero() {
		t.Errorf("lineage %q ends in pid %d, want it to reach pid 1", names, first.Key.PID)
	}
	if first := line[len(line)-1]; first.ContainerID != "" {
		t.Errorf("pid 1 is placed in container %q", first.ContainerID)
	}
	t.Logf("lineage: %q, group %q", names, self.Cgroup)
}
