/*
 * @file pods.go
 * @brief Asks the node which pod of Kubernetes a control group belongs to, once for each group, and says it
 *        with an event that goes before the first one about a process of the group.
 * @author Santiago Caicedo
 */

package app

import (
	"time"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// PodDirectory is what the node says about its pods. It is asked with ids
// that come from the path of a control group, and it answers with names.
type PodDirectory interface {
	// Pod returns the namespace and the name of the pod with a uid.
	Pod(uid string) (namespace, name string, found bool)
	// Container returns the name that a pod gives one of its containers.
	Container(uid, namespace, name, containerID string) (container string, found bool)
}

// Places says where a process is. It is the part of the process table that
// the PodNamer reads.
type Places interface {
	Place(key domain.ProcKey) (cgroup uint64, podUID, containerID string)
}

const (
	// podTries is how many times the node is asked about one control group.
	// The names of a pod are there before its first process. The name of a
	// container comes a moment after it starts, and the container that holds
	// the namespaces of a pod never has one.
	podTries = 5
	// podWait is how long after one try the next one may be made. It doubles
	// every time: five tries take fifteen seconds, counted on the clock of the
	// events.
	podWait = time.Second
	// maxNamedGroups and maxNamedPods bound what is remembered. Control groups
	// are made by whoever runs on the machine.
	maxNamedGroups = 16384
	maxNamedPods   = 4096
)

// podNames are the names of a pod that the node gave.
type podNames struct {
	namespace, name string
	// groups counts the control groups that are remembered for this pod. The
	// names are forgotten with the last one.
	groups int
}

// namedGroup is what was done about one control group.
type namedGroup struct {
	uid string
	// tries counts the times that the node was asked, and next is the time of
	// the events before which it is not asked again.
	tries int
	next  uint64
	// said is set once an event has named the pod of this group, and done
	// when there is nothing left to learn or to try.
	said bool
	done bool
}

// PodNamer is a sink that tells which pod a control group belongs to. It goes
// after the Tracker of the process table and before whatever reads the table
// to explain an event.
//
// When an event is about a process whose control group is that of a pod, and
// the group has no names yet, it asks the node. If the node knows, an event
// with the names goes to the table and on to the next sink, and then the
// event that brought the question. A recording therefore has the names before
// the first event that needs them, and replays to the same alerts on a machine
// that has no pods.
//
// It asks once for each control group and remembers the names of each pod, so
// an execution in a pod that was seen before costs two lookups in a map. What
// it remembers of a group goes when the group is removed, and the names of a
// pod go with its last group. Past its bounds it forgets everything and asks
// again.
type PodNamer struct {
	places Places
	apply  func(domain.Event)
	dir    PodDirectory
	next   EventSink

	groups map[uint64]*namedGroup
	pods   map[string]*podNames
}

// NewPodNamer returns a PodNamer that reads where a process is from places,
// asks dir, applies the events it makes with apply, which is the Apply of the
// process table, and passes every event to next.
func NewPodNamer(places Places, apply func(domain.Event), dir PodDirectory, next EventSink) *PodNamer {
	return &PodNamer{
		places: places, apply: apply, dir: dir, next: next,
		groups: make(map[uint64]*namedGroup), pods: make(map[string]*podNames),
	}
}

// Emit says the names of the pod of the process of the event, if they are due,
// and passes the event on.
func (n *PodNamer) Emit(ev domain.Event) error {
	if ev.Kind == domain.KindCgroupGone && ev.CgroupGone != nil {
		n.forget(ev.CgroupGone.ID)
	}
	if key := subjectOf(ev); !key.IsZero() {
		if pod := n.ask(key, ev.BootNs); pod != nil {
			named := domain.Event{Kind: domain.KindPod, BootNs: ev.BootNs, Time: ev.Time, Pod: pod}
			n.apply(named)
			if err := n.next.Emit(named); err != nil {
				return err
			}
		}
	}
	return n.next.Emit(ev)
}

// subjectOf returns the process that an event describes, or the zero key.
func subjectOf(ev domain.Event) domain.ProcKey {
	switch {
	case ev.Exec != nil:
		return ev.Exec.Key
	case ev.Fork != nil:
		return ev.Fork.Key
	case ev.Snapshot != nil:
		return ev.Snapshot.Key
	case ev.Creds != nil:
		return ev.Creds.Key
	case ev.Code != nil:
		return ev.Code.Key
	case ev.Refused != nil:
		// The process asked for a program and goes on as it was: the alert
		// about it says where it runs.
		return ev.Refused.Key
	default:
		return domain.ProcKey{}
	}
}

// ask returns what there is to say about the control group of a process: nil
// when it is in no pod, when everything was said already, and when the node
// does not know more than the last time.
func (n *PodNamer) ask(key domain.ProcKey, now uint64) *domain.Pod {
	cgroup, uid, containerID := n.places.Place(key)
	if uid == "" {
		return nil
	}
	g := n.groups[cgroup]
	if g != nil && g.uid != uid {
		// The path of the group was told again, and it is another one.
		n.forget(cgroup)
		g = nil
	}
	if g == nil {
		g = n.remember(cgroup, uid)
	}
	if g.done || now < g.next {
		return nil
	}
	g.tries++
	g.next = now + uint64(podWait)<<(g.tries-1)
	g.done = g.tries >= podTries

	pod := n.pods[uid]
	if pod.name == "" {
		namespace, name, found := n.dir.Pod(uid)
		if !found {
			return nil
		}
		pod.namespace, pod.name = namespace, name
	}
	out := &domain.Pod{CgroupID: cgroup, UID: uid, Namespace: pod.namespace, Name: pod.name}
	if containerID == "" {
		// A process of the pod that is in no container: nothing else to learn.
		g.done = true
	} else if container, found := n.dir.Container(uid, pod.namespace, pod.name, containerID); found {
		out.Container, g.done = container, true
	} else if g.said {
		// The pod was said already, and only the name of the container would
		// be news.
		return nil
	}
	g.said = true
	return out
}

// remember starts to keep what is done about a control group.
func (n *PodNamer) remember(cgroup uint64, uid string) *namedGroup {
	if len(n.groups) >= maxNamedGroups || n.pods[uid] == nil && len(n.pods) >= maxNamedPods {
		clear(n.groups)
		clear(n.pods)
	}
	g := &namedGroup{uid: uid}
	n.groups[cgroup] = g
	pod := n.pods[uid]
	if pod == nil {
		pod = &podNames{}
		n.pods[uid] = pod
	}
	pod.groups++
	return g
}

// forget drops what is kept about a control group, and the names of its pod
// when no other group of the pod is left.
func (n *PodNamer) forget(cgroup uint64) {
	g := n.groups[cgroup]
	if g == nil {
		return
	}
	delete(n.groups, cgroup)
	if pod := n.pods[g.uid]; pod != nil {
		if pod.groups--; pod.groups <= 0 {
			delete(n.pods, g.uid)
		}
	}
}
