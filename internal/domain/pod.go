/*
 * @file pod.go
 * @brief The pod of Kubernetes that a control group belongs to, as the files of the node name it.
 * @author Santiago Caicedo
 */

package domain

// Pod says which pod of Kubernetes a control group belongs to.
//
// The uid is in the path of the group. The names are read from the directories
// that the kubelet keeps on the node for the logs of each pod, when a process
// of the group is first seen. They travel as an event so that a recording
// replays to the same alerts on a machine that has no such directories.
//
// The names say where to look. They are no proof: whoever can make a control
// group chooses its path, and whoever can write to the log directories of the
// node chooses what they say.
type Pod struct {
	// CgroupID is the control group that the names are for.
	CgroupID uint64
	// UID is the uid of the pod, as the path of the group has it.
	UID string
	// Namespace and Name are those of the pod.
	Namespace string
	Name      string
	// Container is the name that the pod gives the container of the group. It
	// is empty when the group is not that of a container, and when the name
	// could not be told: the container that holds the namespaces of a pod has
	// none, and the others get theirs a moment after they start.
	Container string
}
