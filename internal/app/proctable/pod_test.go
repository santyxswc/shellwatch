/*
 * @file pod_test.go
 * @brief Pod uids in the control group paths that the kubelet makes, and the names of a pod in the table.
 * @author Santiago Caicedo
 */

package proctable

import (
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestPodUID(t *testing.T) {
	const (
		uid      = "0a1b2c3d-1111-2222-3333-444455556666"
		escaped  = "0a1b2c3d_1111_2222_3333_444455556666"
		static   = "5f2d9c1e8a7b4c3d9e0f1a2b3c4d5e6f"
		otherUID = "ffffffff-1111-2222-3333-444455556666"
	)
	id := strings.Repeat("0123456789abcdef", 4)
	node := "/system.slice/docker-" + strings.Repeat("e", 64) + ".scope"

	tests := []struct{ name, path, want string }{
		// The systemd driver: a dash is a level, so the uid has underscores.
		{"systemd, burstable", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + escaped + ".slice", uid},
		{"systemd, best effort", "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + escaped + ".slice", uid},
		{"systemd, guaranteed: no level for the class", "/kubepods.slice/kubepods-pod" + escaped + ".slice", uid},
		{"systemd, a container of containerd", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + escaped + ".slice/cri-containerd-" + id + ".scope", uid},
		{"systemd, a container of cri-o", "/kubepods.slice/kubepods-pod" + escaped + ".slice/crio-" + id + ".scope", uid},
		{"systemd, a group that the container made", "/kubepods.slice/kubepods-pod" + escaped + ".slice/cri-containerd-" + id + ".scope/init.scope", uid},
		{"systemd, uid with dashes", "/kubepods.slice/kubepods-pod" + uid + ".slice", uid},
		{"systemd, the kubelet under a parent group", "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod" + escaped + ".slice", uid},
		{"systemd, a node that is a container", node + "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod" + escaped + ".slice/cri-containerd-" + id + ".scope", uid},
		{"systemd, a pod read from a file", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + static + ".slice", static},
		// The cgroupfs driver: plain directories, and the uid as it is.
		{"cgroupfs, burstable", "/kubepods/burstable/pod" + uid, uid},
		{"cgroupfs, best effort", "/kubepods/besteffort/pod" + uid, uid},
		{"cgroupfs, guaranteed", "/kubepods/pod" + uid, uid},
		{"cgroupfs, a container", "/kubepods/burstable/pod" + uid + "/" + id, uid},
		{"cgroupfs, a container of cri-o", "/kubepods/burstable/pod" + uid + "/crio-" + id, uid},
		{"cgroupfs, uid with underscores is not one", "/kubepods/burstable/pod" + escaped, ""},
		{"cgroupfs, the kubelet under a parent group", "/kubelet/kubepods/burstable/pod" + uid + "/" + id, uid},
		{"cgroupfs, a pod read from a file", "/kubepods/besteffort/pod" + static, static},
		// A pod in a pod: the innermost says where the process runs.
		{"nested: the innermost wins", "/kubepods/burstable/pod" + otherUID + "/" + id + "/kubepods/pod" + uid, uid},
		// What is not a pod.
		{"the group of the class", "/kubepods.slice/kubepods-burstable.slice", ""},
		{"the group of all pods", "/kubepods.slice", ""},
		{"cgroupfs, no kubepods above", "/user.slice/pod" + uid, ""},
		{"cgroupfs, kubepods is only part of a name", "/mykubepods/pod" + uid, ""},
		{"systemd, not under a kubepods name", "/user.slice/user-pod" + escaped + ".slice", ""},
		{"systemd, another class", "/kubepods.slice/kubepods-other-pod" + escaped + ".slice", ""},
		{"systemd, a scope and not a slice", "/kubepods.slice/kubepods-pod" + escaped + ".scope", ""},
		{"uid too short", "/kubepods/pod0a1b", ""},
		{"uid too long", "/kubepods/pod" + strings.Repeat("a", 65), ""},
		{"uid of 64", "/kubepods/pod" + strings.Repeat("a", 64), strings.Repeat("a", 64)},
		{"uid in capitals", "/kubepods/pod" + strings.ToUpper(uid), ""},
		{"uid with a control character", "/kubepods/pod0a1b2c3d\x1b[2J", ""},
		{"uid with a dot", "/kubepods/pod0a1b2c3d.1111", ""},
		{"a container alone", "/system.slice/docker-" + id + ".scope", ""},
		{"root", "/", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PodUID(tt.path); got != tt.want {
				t.Errorf("PodUID(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

// inPod builds a table with one process in the control group of a container
// of a pod, and returns it with the key of the process.
func inPod(path string, truncated bool) (*Table, domain.ProcKey) {
	t := New(Options{})
	key := domain.ProcKey{PID: 42, StartNs: 1000}
	t.Apply(domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: path, PathTruncated: truncated}})
	t.Apply(domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: domain.Process{Key: key, CgroupID: 7}, Filename: "/bin/sh"}})
	return t, key
}

func TestThePodOfAProcessComesFromItsGroupAndItsNamesFromAnEvent(t *testing.T) {
	const uid = "0a1b2c3d-1111-2222-3333-444455556666"
	id := strings.Repeat("0123456789abcdef", 4)
	table, key := inPod("/kubepods/burstable/pod"+uid+"/"+id, false)

	if cgroup, pod, container := table.Place(key); cgroup != 7 || pod != uid || container != id {
		t.Errorf("Place = %d, %q, %q; want 7, the uid and the id", cgroup, pod, container)
	}
	entry, _ := table.Get(key)
	if want := (Pod{UID: uid}); entry.Pod != want || entry.ContainerID != id {
		t.Errorf("before the names: pod %+v in container %q, want %+v in %q", entry.Pod, entry.ContainerID, want, id)
	}

	table.Apply(domain.Event{Kind: domain.KindPod, Pod: &domain.Pod{CgroupID: 7, UID: uid, Namespace: "shop", Name: "web-0", Container: "app"}})
	entry, _ = table.Get(key)
	if want := (Pod{UID: uid, Namespace: "shop", Name: "web-0", Container: "app"}); entry.Pod != want {
		t.Errorf("after the names: pod %+v, want %+v", entry.Pod, want)
	}
	if got := table.Stats().Malformed; got != 0 {
		t.Errorf("%d malformed event(s), want none", got)
	}

	// The names go with the group.
	table.Apply(domain.Event{Kind: domain.KindExit, Exit: &domain.Exit{Proc: key}})
	table.Apply(domain.Event{Kind: domain.KindCgroupGone, CgroupGone: &domain.CgroupGone{ID: 7}})
	table.Apply(domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: "/kubepods/burstable/pod" + uid + "/" + id}})
	table.Apply(domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: domain.Process{Key: key, CgroupID: 7}}})
	entry, _ = table.Get(key)
	if want := (Pod{UID: uid}); entry.Pod != want {
		t.Errorf("after the group was removed and made again: pod %+v, want %+v", entry.Pod, want)
	}
}

func TestNamesOfAPodAreRefusedWhenTheGroupDoesNotSayThatPod(t *testing.T) {
	const uid = "0a1b2c3d-1111-2222-3333-444455556666"
	id := strings.Repeat("0123456789abcdef", 4)
	tests := []struct {
		name string
		path string
		pod  domain.Pod
	}{
		{"a group that is not known", "/kubepods/pod" + uid, domain.Pod{CgroupID: 8, UID: uid, Namespace: "shop", Name: "web-0"}},
		{"no group at all", "/kubepods/pod" + uid, domain.Pod{UID: uid, Namespace: "shop", Name: "web-0"}},
		{"a group of another pod", "/kubepods/pod" + uid, domain.Pod{CgroupID: 7, UID: "ffffffff-1111-2222-3333-444455556666", Namespace: "shop", Name: "web-0"}},
		{"a group of no pod", "/system.slice/docker-" + id + ".scope", domain.Pod{CgroupID: 7, UID: uid, Namespace: "shop", Name: "web-0"}},
		{"a group of no pod and no uid", "/system.slice/sshd.service", domain.Pod{CgroupID: 7, Namespace: "shop", Name: "web-0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table, key := inPod(tt.path, false)
			table.Apply(domain.Event{Kind: domain.KindPod, Pod: &tt.pod})
			entry, _ := table.Get(key)
			if entry.Pod.Name != "" || entry.Pod.Namespace != "" {
				t.Errorf("the process is in pod %+v", entry.Pod)
			}
			if got := table.Stats().Malformed; got != 1 {
				t.Errorf("%d malformed event(s), want 1", got)
			}
		})
	}
}

func TestAPathThatWasCutNamesNoPodByItsLastPart(t *testing.T) {
	const uid = "0a1b2c3d-1111-2222-3333-444455556666"
	id := strings.Repeat("0123456789abcdef", 4)

	// The id of the container was cut: the pod above it is whole.
	table, key := inPod("/kubepods/burstable/pod"+uid+"/"+id[:40], true)
	if _, pod, container := table.Place(key); pod != uid || container != "" {
		t.Errorf("Place = %q, %q; want the pod and no container", pod, container)
	}
	// The uid was cut, and what is left of it has the form of one.
	table, key = inPod("/kubepods/burstable/pod"+uid[:20], true)
	if _, pod, _ := table.Place(key); pod != "" {
		t.Errorf("a uid that was cut names pod %q", pod)
	}
}

func TestAGroupThatIsToldAgainWithAnotherPathLosesItsNames(t *testing.T) {
	const uid = "0a1b2c3d-1111-2222-3333-444455556666"
	table, key := inPod("/kubepods/pod"+uid, false)
	table.Apply(domain.Event{Kind: domain.KindPod, Pod: &domain.Pod{CgroupID: 7, UID: uid, Namespace: "shop", Name: "web-0"}})
	table.Apply(domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: "/kubepods/podffffffff-1111-2222-3333-444455556666"}})
	entry, _ := table.Get(key)
	if want := (Pod{UID: "ffffffff-1111-2222-3333-444455556666"}); entry.Pod != want {
		t.Errorf("pod %+v, want %+v", entry.Pod, want)
	}
}

func TestPlaceOfAProcessThatIsNotHeldOrHasNoGroup(t *testing.T) {
	table := New(Options{})
	if cgroup, pod, container := table.Place(domain.ProcKey{PID: 1, StartNs: 1}); cgroup != 0 || pod != "" || container != "" {
		t.Errorf("Place of an unknown process = %d, %q, %q", cgroup, pod, container)
	}
	key := domain.ProcKey{PID: 42, StartNs: 1000}
	table.Apply(domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: domain.Process{Key: key, CgroupID: 9}}})
	if cgroup, pod, container := table.Place(key); cgroup != 0 || pod != "" || container != "" {
		t.Errorf("Place in an unknown group = %d, %q, %q", cgroup, pod, container)
	}
}
