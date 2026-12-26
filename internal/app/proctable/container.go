/*
 * @file container.go
 * @brief Recognition of container ids, and of the pods of Kubernetes, in the path of a control group.
 * @author Santiago Caicedo
 */

package proctable

import "strings"

// containerIDLen is the number of hex digits of a container id.
const containerIDLen = 64

// scopePrefixes are the names the runtimes give their systemd scopes, before
// the id.
var scopePrefixes = [...]string{"docker-", "cri-containerd-", "crio-", "libpod-"}

// ContainerID returns the id of the container that a control group belongs to,
// or "" when the path is not a container's.
//
// The components are read from the last to the first, because a container can
// create groups of its own below the one its runtime made, and containers can
// be nested: the innermost one is the one that says where a process runs. The
// id is only as trustworthy as the path: whoever may create control groups can
// give one any name.
func ContainerID(cgroupPath string) string {
	for rest := cgroupPath; rest != ""; rest = parentPath(rest) {
		if id := componentID(rest[strings.LastIndexByte(rest, '/')+1:]); id != "" {
			return id
		}
	}
	return ""
}

// parentPath returns the path without its last component.
func parentPath(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return ""
	}
	return path[:i]
}

// componentID returns the container id named by one path component, or "".
func componentID(name string) string {
	if scope, ok := strings.CutSuffix(name, ".scope"); ok {
		for _, prefix := range scopePrefixes {
			if id, found := strings.CutPrefix(scope, prefix); found && isContainerID(id) {
				return id
			}
		}
		return ""
	}
	if isContainerID(name) {
		return name
	}
	// CRI-O names its groups the same way when systemd does not make them.
	if id, found := strings.CutPrefix(name, "crio-"); found && isContainerID(id) {
		return id
	}
	return ""
}

// isContainerID reports whether s is exactly 64 lowercase hex digits.
func isContainerID(s string) bool {
	if len(s) != containerIDLen {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Bounds of the uid of a pod. The API server gives a UUID of 36 characters,
// and the kubelet gives a pod that it read from a file a hash of 32.
const (
	minPodUID = 8
	maxPodUID = 64
)

// PodUID returns the uid of the pod of Kubernetes that a control group belongs
// to, or "" when the path is not that of a pod.
//
// The kubelet makes one group for each pod and puts its containers below it.
// With the cgroupfs driver the group is /kubepods/burstable/pod<uid>, and
// /kubepods/pod<uid> for a pod with guaranteed resources. With the systemd
// driver it is /kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice,
// where the dashes of the uid are underscores, because a dash means a level to
// systemd. The uid comes back with dashes, as the API has it.
//
// As with ContainerID, the innermost one wins, and the uid is only as
// trustworthy as the path.
func PodUID(cgroupPath string) string {
	for rest := cgroupPath; rest != ""; rest = parentPath(rest) {
		if uid := componentPodUID(rest[strings.LastIndexByte(rest, '/')+1:], parentPath(rest)); uid != "" {
			return uid
		}
	}
	return ""
}

// componentPodUID returns the uid of the pod named by one path component, or
// "". parent is the path above the component.
func componentPodUID(name, parent string) string {
	if slice, ok := strings.CutSuffix(name, ".slice"); ok {
		// kubepods-pod<uid>, kubepods-burstable-pod<uid>, and the same after the
		// name of a parent group that the kubelet was given.
		i := strings.LastIndex(slice, "-pod")
		if i < 0 || !strings.HasSuffix(strings.TrimSuffix(strings.TrimSuffix(slice[:i], "-burstable"), "-besteffort"), "kubepods") {
			return ""
		}
		uid := strings.ReplaceAll(slice[i+len("-pod"):], "_", "-")
		if !isPodUID(uid) {
			return ""
		}
		return uid
	}
	uid, ok := strings.CutPrefix(name, "pod")
	if !ok || !isPodUID(uid) || !strings.Contains(parent+"/", "/kubepods/") {
		return ""
	}
	return uid
}

// isPodUID reports whether s has the form of the uid of a pod: lowercase hex
// digits and dashes, and neither too short nor too long to be one.
func isPodUID(s string) bool {
	if len(s) < minPodUID || len(s) > maxPodUID {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != '-' {
			return false
		}
	}
	return true
}
