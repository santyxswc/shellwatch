/*
 * @file lineage_test.go
 * @brief Tests of what the text output says about where a process came from and which container it is in.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// lineages is a fixed answer to where each process came from.
type lineages map[domain.ProcKey][]proctable.Entry

// Lineage returns the answer for key.
func (l lineages) Lineage(key domain.ProcKey) []proctable.Entry { return l[key] }

// chain returns a lineage with the given names, the process itself first. The
// last one has no parent unless cut is set.
func chain(cut bool, names ...string) []proctable.Entry {
	line := make([]proctable.Entry, len(names))
	for i, name := range names {
		line[i].Comm = name
		line[i].Key = domain.ProcKey{PID: uint32(100 - i), StartNs: 1} //nolint:gosec // a handful of names
		if i < len(names)-1 || cut {
			line[i].Parent = domain.ProcKey{PID: uint32(99 - i), StartNs: 1} //nolint:gosec // a handful of names
		}
	}
	return line
}

// emitWith prints one execution with the given lineage and returns the line.
func emitWith(t *testing.T, line []proctable.Entry) string {
	t.Helper()
	ev := execEvent("python3", "/usr/bin/python3", "python3")
	var buf bytes.Buffer
	w := NewWriter(&buf, testZone).WithProcesses(lineages{ev.Exec.Key: line})
	if err := w.Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	return buf.String()
}

func TestExecShowsWhereTheProcessCameFrom(t *testing.T) {
	const id = "3f2a9c1d5e7b00112233445566778899aabbccddeeff00112233445566778899"
	inContainer := chain(false, "python3", "bash", "containerd-shim", "systemd")
	inContainer[0].ContainerID = id
	parentInContainer := chain(false, "python3", "bash")
	parentInContainer[1].ContainerID = id

	long := make([]string, 40)
	for i := range long {
		long[i] = fmt.Sprintf("p%d", i)
	}

	tests := []struct {
		name string
		line []proctable.Entry
		want string
	}{
		{"whole chain, oldest first", chain(false, "python3", "bash", "sshd", "systemd"), ` lineage=["systemd" "sshd" "bash" "python3"]`},
		{"the process alone", chain(false, "python3"), ` lineage=["python3"]`},
		{"an ancestor is missing", chain(true, "python3", "bash"), ` lineage=[... "bash" "python3"]`},
		{"in a container", inContainer, ` lineage=["systemd" "containerd-shim" "bash" "python3"] container=3f2a9c1d5e7b`},
		{"only the container of the process counts", parentInContainer, ` lineage=["bash" "python3"]`},
		{"a long chain shows the nearest", chain(false, long...), ` lineage=[... "p15" "p14" "p13" "p12" "p11" "p10" "p9" "p8" "p7" "p6" "p5" "p4" "p3" "p2" "p1" "p0"]`},
		{"nothing known", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := emitWith(t, tt.line)
			const before = ` args=["python3"] stdio=[- - -]`
			_, after, found := strings.Cut(strings.TrimSuffix(got, "\n"), before)
			if !found || after != tt.want {
				t.Errorf("line = %q\nwant after the descriptors %q", got, tt.want)
			}
		})
	}
}

func TestLineageEscapesHostileNames(t *testing.T) {
	// A process chooses its own name, and so the names of its descendants' ancestors.
	got := emitWith(t, chain(false, "python3", "a\x1b[2J\n", "b\u202e\" lineage=[\"systemd"))
	if strings.ContainsAny(strings.TrimSuffix(got, "\n"), "\x1b\n\u202e") {
		t.Errorf("a raw control character reached the output: %q", got)
	}
	want := ` lineage=["b\u202e\" lineage=[\"systemd" "a\x1b[2J\n" "python3"]` + "\n"
	if !strings.HasSuffix(got, want) {
		t.Errorf("line = %q\nwant it to end in %q", got, want)
	}
}

func TestOnlyExecutionsSayWhereTheyCameFrom(t *testing.T) {
	ev := forkEvent("bash")
	var buf bytes.Buffer
	w := NewWriter(&buf, testZone).WithProcesses(lineages{ev.Fork.Key: chain(false, "bash", "systemd")})
	if err := w.Emit(ev); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if strings.Contains(buf.String(), "lineage") {
		t.Errorf("a fork line carries a lineage: %q", buf.String())
	}
}
