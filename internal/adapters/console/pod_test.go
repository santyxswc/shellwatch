/*
 * @file pod_test.go
 * @brief Tests of what the text output says about the pod of Kubernetes that a process runs in, and that the
 *        names of a pod cannot reach the terminal unescaped.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// podUID is the uid of the pod of the tests.
const podUID = "0a1b2c3d-1111-2222-3333-444455556666"

func TestAlertShowsThePodAfterTheContainer(t *testing.T) {
	tests := []struct {
		name      string
		container string
		pod       proctable.Pod
		want      string
	}{
		{"no pod", "3f2a9c1d5e7b", proctable.Pod{}, ` container=3f2a9c1d5e7b`},
		{
			"a container of a pod", "3f2a9c1d5e7b",
			proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d", Container: "app"},
			` container=3f2a9c1d5e7b namespace="shop" pod="web-7c9d" container_name="app"`,
		},
		{
			"a container whose name is not known", "3f2a9c1d5e7b",
			proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d"},
			` container=3f2a9c1d5e7b namespace="shop" pod="web-7c9d"`,
		},
		{
			"a pod and no container", "",
			proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d"},
			` namespace="shop" pod="web-7c9d"`,
		},
		{
			"a pod that the node did not name", "3f2a9c1d5e7b",
			proctable.Pod{UID: podUID},
			` container=3f2a9c1d5e7b pod_uid="` + podUID + `"`,
		},
		{
			"names that a terminal would act on", "3f2a9c1d5e7b",
			proctable.Pod{UID: podUID, Namespace: "a\x1b[2Jb", Name: "x\ny why=[\"fake\"]", Container: "c\u202ed\xff"},
			` container=3f2a9c1d5e7b namespace="a\x1b[2Jb" pod="x\ny why=[\"fake\"]" container_name="c\u202ed\xff"`,
		},
		{
			"a uid that a terminal would act on", "3f2a9c1d5e7b",
			proctable.Pod{UID: "a\x1b[2J\"b"},
			` container=3f2a9c1d5e7b pod_uid="a\x1b[2J\"b"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Container, a.Pod = tt.container, tt.pod
			got := printed(t, a)
			for _, c := range []byte(got[:len(got)-1]) {
				if c < 0x20 || c > 0x7e {
					t.Fatalf("byte %#x reached the line: %q", c, got)
				}
			}
			_, after, found := strings.Cut(got, `"bash"]`)
			if !found {
				t.Fatalf("no lineage in %q", got)
			}
			if shown, _, _ := strings.Cut(after, ` why=["first reason"`); shown != tt.want {
				t.Errorf("after the lineage: %s, want %s", shown, tt.want)
			}
		})
	}
}

func TestTheEventOfAPodIsOneLine(t *testing.T) {
	tests := []struct {
		name string
		pod  domain.Pod
		want string
	}{
		{
			"with the name of the container",
			domain.Pod{CgroupID: 5150, UID: podUID, Namespace: "shop", Name: "web-7c9d", Container: "app"},
			`pod cgroup=5150 namespace="shop" pod="web-7c9d" container_name="app"`,
		},
		{
			"without it",
			domain.Pod{CgroupID: 5150, UID: podUID, Namespace: "shop", Name: "web-7c9d"},
			`pod cgroup=5150 namespace="shop" pod="web-7c9d"`,
		},
		{
			"names that a terminal would act on",
			domain.Pod{CgroupID: 5150, UID: podUID, Namespace: "a\x1b[2Jb", Name: "x\ny"},
			`pod cgroup=5150 namespace="a\x1b[2Jb" pod="x\ny"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := event(domain.KindPod)
			ev.Pod = &tt.pod
			var buf bytes.Buffer
			if err := NewWriter(&buf, testZone).Emit(ev); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			line := buf.String()
			if strings.Count(line, "\n") != 1 || strings.ContainsRune(line, '\x1b') {
				t.Errorf("not one clean line: %q", line)
			}
			if !strings.HasSuffix(line, " "+tt.want+"\n") {
				t.Errorf("line = %q\nwant it to end with %q", line, tt.want)
			}
		})
	}
}
