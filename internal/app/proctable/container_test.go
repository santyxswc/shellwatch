/*
 * @file container_test.go
 * @brief Container ids in the control group paths that real runtimes produce.
 * @author Santiago Caicedo
 */

package proctable

import (
	"strings"
	"testing"
)

func TestContainerID(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	other := strings.Repeat("f", 64)
	pod := "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1234_abcd.slice"
	user := "/user.slice/user-1000.slice/user@1000.service/user.slice"

	tests := []struct{ name, path, want string }{
		{"docker systemd driver", "/system.slice/docker-" + id + ".scope", id},
		{"docker cgroupfs driver", "/docker/" + id, id},
		{"containerd systemd driver", pod + "/cri-containerd-" + id + ".scope", id},
		{"containerd cgroupfs driver", "/kubepods/besteffort/pod9f0e/" + id, id},
		{"cri-o", pod + "/crio-" + id + ".scope", id},
		{"cri-o cgroupfs driver", "/kubepods/besteffort/pod9f0e/crio-" + id, id},
		{"cri-o monitor, cgroupfs driver", "/kubepods/besteffort/pod9f0e/crio-conmon-" + id, ""},
		{"cri-o monitor", pod + "/crio-conmon-" + id + ".scope", ""},
		{"podman rootless with leaf", user + "/libpod-" + id + ".scope/container", id},
		{"podman monitor", user + "/libpod-conmon-" + id + ".scope", ""},
		{"systemd inside a container", "/system.slice/docker-" + id + ".scope/init.scope", id},
		{"service inside a container", "/docker/" + id + "/system.slice/cron.service", id},
		{"nested: the innermost wins", "/docker/" + other + "/docker/" + id, id},
		{"trailing slash", "/docker/" + id + "/", id},
		{"no leading slash", id, id},
		{"plain service", "/system.slice/sshd.service", ""},
		{"session scope", "/user.slice/user-1000.slice/session-3.scope", ""},
		{"root", "/", ""},
		{"empty", "", ""},
		{"uppercase", "/docker/" + strings.ToUpper(id), ""},
		{"63 digits", "/docker/" + id[:63], ""},
		{"65 digits", "/docker/" + id + "a", ""},
		{"63 digits in a scope", "/system.slice/docker-" + id[:63] + ".scope", ""},
		{"65 digits in a scope", "/system.slice/docker-" + id + "a.scope", ""},
		{"not hex", "/docker/" + id[:63] + "g", ""},
		{"unknown runtime", "/system.slice/lxc-" + id + ".scope", ""},
		{"prefix without scope", "/system.slice/docker-" + id, ""},
		{"bare id with scope", "/system.slice/" + id + ".scope", ""},
		{"id in a service name", "/system.slice/docker-" + id + ".service", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ContainerID(tt.path); got != tt.want {
				t.Errorf("ContainerID(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}
