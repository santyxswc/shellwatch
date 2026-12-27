/*
 * @file podlogs.go
 * @brief Reads the names of the pods of a node, and of their containers, from the directories where the
 *        kubelet keeps their logs. It talks to nobody.
 * @author Santiago Caicedo
 */

// Package podlogs tells the names of the pods of a Kubernetes node from files
// of the node, with no connection to the API server nor to the container
// runtime.
//
// The kubelet keeps the logs of each pod in /var/log/pods, in a directory
// called <namespace>_<pod name>_<pod uid>, with one directory inside it for
// each container, called as the container. It makes the directory of the pod
// before the first container of the pod. After it has started a container it
// also makes a link in /var/log/containers, called
// <pod name>_<namespace>_<container name>-<container id>.log, to the log of
// the container. The first tells the pod of a uid, and the second tells which
// container of the pod has an id. See ADR 0025.
//
// The kubelet makes /var/log/pods for root alone, and the sensor is not root
// once it watches. So the directory is opened when a Dir is made, while the
// process still may, and kept open. What is kept lets its holder list the
// names in that one directory. It does not let it open what is under them:
// the kernel asks for the right to pass through a directory at every use, and
// that right is gone. /var/log/containers is open to every user of the node.
//
// Everything that is read is a name in a directory, and names are hostile
// input: the directories can be written by whoever is root on the node, and by
// a pod that was given /var/log. A name that is not what the kubelet would
// have made is skipped. A question with two answers has none.
package podlogs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Where the kubelet keeps the logs, on every node.
const (
	DefaultPods       = "/var/log/pods"
	DefaultContainers = "/var/log/containers"
)

const (
	// maxPods and maxLinks bound how many names of a directory are read. A
	// node runs some hundreds of pods at most, with a few containers each.
	maxPods  = 16384
	maxLinks = 16384
	// readAtOnce is how many names are asked from a directory in one go.
	readAtOnce = 256
	// maxLink is the longest name that the kubelet gives a link. A longer one
	// is cut, and the cut takes the end of the id of the container away: such
	// a link does not end as the link of a container does, and is not one.
	maxLink = 255
	// logSuffix ends the name of every link.
	logSuffix = ".log"
	// idLen is the length of the id of a container.
	idLen = 64
	// Bounds of the names of Kubernetes: a namespace and a container are a
	// label of DNS, and a pod is a subdomain.
	maxLabel     = 63
	maxSubdomain = 253
)

// Dir reads the names from two directories. It remembers no answer: whoever
// asks does that.
type Dir struct {
	pods, containers string

	// mu guards held, which has one position for all its readers.
	mu sync.Mutex
	// held is the directory of the logs of the pods, open since New. It is nil
	// when the directory was not there, or could not be opened.
	held *os.File
}

// New returns a Dir over the directory of the logs of the pods and the one of
// the links to the logs of the containers. Call it while the process may still
// open the first: see the package.
func New(pods, containers string) *Dir {
	d := &Dir{pods: pods, containers: containers}
	if f, err := os.Open(pods); err == nil { //nolint:gosec // the directory of the kubelet
		d.held = f
	}
	return d
}

// Pod returns the namespace and the name of the pod with a uid. It is not
// found when no pod has that uid, and when two names claim it.
//
// The answer is the name of a directory of the logs of the pods. When that
// directory cannot be listed, it is what the links to the logs of the
// containers of the pod say, which are there once a container has started.
func (d *Dir) Pod(uid string) (namespace, name string, found bool) {
	if uid == "" || strings.ContainsAny(uid, "_/") {
		return "", "", false
	}
	suffix := "_" + uid
	err := d.eachPod(func(entry string) bool {
		rest, ok := strings.CutSuffix(entry, suffix)
		if !ok {
			return true
		}
		ns, pod, ok := strings.Cut(rest, "_")
		if !ok || !isLabel(ns) || !isSubdomain(pod) {
			// Neither name can have an underscore, so a third one, or none,
			// is not the work of the kubelet.
			return true
		}
		if found {
			namespace, name, found = "", "", false
			return false
		}
		namespace, name, found = ns, pod, true
		return true
	})
	if err != nil {
		return d.podOfLinks(uid)
	}
	return namespace, name, found
}

// podOfLinks returns the namespace and the name that the links to the logs of
// the containers give the pod with a uid. Links that disagree say nothing.
func (d *Dir) podOfLinks(uid string) (namespace, name string, found bool) {
	disagree := false
	err := eachName(d.containers, maxLinks, func(link string) bool {
		pod, ns, container, ok := splitLink(link)
		if !ok || !d.leadsTo(link, ns+"_"+pod+"_"+uid+"/"+container) {
			return true
		}
		if found && (ns != namespace || pod != name) {
			disagree = true
			return false
		}
		namespace, name, found = ns, pod, true
		return true
	})
	if err != nil || disagree {
		return "", "", false
	}
	return namespace, name, found
}

// splitLink takes the name of a link to the log of a container apart. The
// three names have no underscore, and the id of the container is the end.
func splitLink(link string) (pod, namespace, container string, ok bool) {
	rest, ok := strings.CutSuffix(link, logSuffix)
	if !ok || len(link) > maxLink {
		return "", "", "", false
	}
	parts := strings.Split(rest, "_")
	if len(parts) != 3 || len(parts[2]) < idLen+2 {
		return "", "", "", false
	}
	pod, namespace = parts[0], parts[1]
	at := len(parts[2]) - idLen
	container = parts[2][:at-1]
	if parts[2][at-1] != '-' || !isHex(parts[2][at:]) || !isSubdomain(pod) || !isLabel(namespace) || !isLabel(container) {
		return "", "", "", false
	}
	return pod, namespace, container, true
}

// Container returns the name that a pod gives the container with an id. The
// pod is the one that Pod returned for the uid.
//
// A name counts when the link that the kubelet makes for a container of that
// pod and that id is there, and leads into the directory of that name among
// the logs of that pod. It is not found before the kubelet has made the link,
// for the container that holds the namespaces of the pod, which has no log,
// and when the names are so long that the kubelet cut the id from the link.
func (d *Dir) Container(uid, namespace, name, containerID string) (container string, found bool) {
	if !isLabel(namespace) || !isSubdomain(name) || !isHex(containerID) || uid == "" || strings.ContainsAny(uid, "_/") {
		return "", false
	}
	prefix, suffix := name+"_"+namespace+"_", "-"+containerID+logSuffix
	podDir := namespace + "_" + name + "_" + uid
	err := eachName(d.containers, maxLinks, func(link string) bool {
		if len(link) > maxLink || !strings.HasPrefix(link, prefix) || !strings.HasSuffix(link, suffix) || len(link) <= len(prefix)+len(suffix) {
			return true
		}
		entry := link[len(prefix) : len(link)-len(suffix)]
		if !isLabel(entry) || !d.leadsTo(link, podDir+"/"+entry) {
			return true
		}
		if found {
			container, found = "", false
			return false
		}
		container, found = entry, true
		return true
	})
	if err != nil {
		return "", false
	}
	return container, found
}

// leadsTo reports whether a name in the directory of the links is a symbolic
// link to a file of the directory dir of the logs of the pods. Where the logs
// of the pods are on the node can be another place than where this process
// sees them, so only the end of the path is compared. The link is read and
// not followed.
func (d *Dir) leadsTo(link, dir string) bool {
	path := filepath.Join(d.containers, link)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	target, err := os.Readlink(path)
	if err != nil {
		return false
	}
	return strings.HasSuffix(filepath.Dir(target), "/"+dir)
}

// eachPod calls visit with every name in the directory of the logs of the
// pods: through the directory that is held open, and by its path when none is.
func (d *Dir) eachPod(visit func(name string) bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held != nil {
		// A directory is read from where the last reader left it.
		if _, err := d.held.Seek(0, io.SeekStart); err == nil {
			return readNames(d.held, maxPods, visit)
		}
	}
	return eachName(d.pods, maxPods, visit)
}

// eachName calls visit with every name in dir, until visit returns false or
// limit names were read.
func eachName(dir string, limit int, visit func(name string) bool) error {
	f, err := os.Open(dir) //nolint:gosec // one of the two directories
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	return readNames(f, limit, visit)
}

// readNames calls visit with the names that an open directory has from its
// position on, until visit returns false or limit names were read. Only names
// are read: what a name is, a directory or a file or a link, is not asked,
// since that would be a question about a path.
func readNames(f *os.File, limit int, visit func(name string) bool) error {
	for read := 0; read < limit; {
		names, err := f.Readdirnames(min(readAtOnce, limit-read))
		for _, name := range names {
			if !visit(name) {
				return nil
			}
		}
		read += len(names)
		if errors.Is(err, io.EOF) || len(names) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// isLabel reports whether s is a label of DNS as Kubernetes asks for one:
// lowercase letters, digits and dashes, with a letter or a digit at both ends,
// and 63 characters at most.
func isLabel(s string) bool {
	if s == "" || len(s) > maxLabel || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// isSubdomain reports whether s is a subdomain of DNS as Kubernetes asks for
// one: labels joined by dots, 253 characters at most.
func isSubdomain(s string) bool {
	if s == "" || len(s) > maxSubdomain {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

// isHex reports whether s is the id of a container: 64 lowercase hex digits.
func isHex(s string) bool {
	if len(s) != idLen {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
