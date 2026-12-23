/*
 * @file container.go
 * @brief Recognition of container ids in the path of a control group.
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
