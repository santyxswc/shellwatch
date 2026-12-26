/*
 * @file cgroups.go
 * @brief Bounded memory of control group paths, so that a process can be placed in a container.
 * @author Santiago Caicedo
 */

package proctable

import "github.com/santyxswc/shellwatch/internal/domain"

// group is a control group whose path is known.
type group struct {
	id        uint64
	path      string
	truncated bool
	gone      bool
	// container and pod are the ids that the path names, or empty.
	container string
	pod       string
	// names are those of the pod and of its container, once an event has said
	// them. They go with the group.
	names  *Pod
	queued item[*group]
}

// Pod places a process in a pod of Kubernetes.
type Pod struct {
	// UID is the uid of the pod, from the path of the control group. It is
	// empty when the group is not of a pod, and then so is the rest.
	UID string
	// Namespace and Name are those of the pod, and Container the name the pod
	// gives the container. They are empty until the node has said them.
	Namespace string
	Name      string
	Container string
}

// groups maps control group ids to paths.
//
// A group is in exactly one of three queues, which are also the order in which
// they are given up when the map is full: removed groups, then groups with no
// held process, then groups with one. Creating many empty groups therefore
// cannot push out the group of a process that is being watched.
type groups struct {
	limit int
	byID  map[uint64]*group
	// members counts the held entries in each group, known or not: the
	// processes of a group can be reported before the group itself.
	members map[uint64]int

	removed, idle, occupied queue[*group]
	evicted                 uint64
}

// add records or updates the path of a group.
func (g *groups) add(c *domain.Cgroup) {
	gr := g.byID[c.ID]
	if gr == nil {
		if len(g.byID) >= g.limit {
			g.evict()
		}
		gr = &group{id: c.ID}
		gr.queued.owner = gr
		g.byID[c.ID] = gr
	}
	gr.path, gr.truncated, gr.gone = c.Path, c.PathTruncated, false
	whole := gr.path
	if gr.truncated {
		// The last component was cut short, so what is left of it may look
		// like an id that it is not.
		whole = parentPath(whole)
	}
	container, pod := ContainerID(whole), PodUID(whole)
	if gr.names != nil && pod != gr.pod {
		// The names were those of another path.
		gr.names = nil
	}
	gr.container, gr.pod = container, pod
	g.place(gr)
}

// remove forgets a group that was removed, unless a held process is still in
// it and has to be explained.
func (g *groups) remove(id uint64) {
	gr := g.byID[id]
	switch {
	case gr == nil || gr.gone:
	case g.members[id] == 0:
		g.drop(gr)
	default:
		gr.gone = true
		g.removed.push(&gr.queued)
	}
}

// join counts one more held entry in a group. Zero means the group is unknown.
func (g *groups) join(id uint64) {
	if id == 0 {
		return
	}
	g.members[id]++
	if gr := g.byID[id]; gr != nil && !gr.gone {
		g.occupied.push(&gr.queued)
	}
}

// leave undoes join.
func (g *groups) leave(id uint64) {
	if id == 0 {
		return
	}
	g.members[id]--
	if g.members[id] > 0 {
		return
	}
	delete(g.members, id)
	switch gr := g.byID[id]; {
	case gr == nil:
	case gr.gone:
		g.drop(gr)
	default:
		g.idle.push(&gr.queued)
	}
}

// place puts a group that is not removed in the queue its membership asks for.
func (g *groups) place(gr *group) {
	if g.members[gr.id] > 0 {
		g.occupied.push(&gr.queued)
		return
	}
	g.idle.push(&gr.queued)
}

// evict gives up the group that matters least.
func (g *groups) evict() {
	for _, q := range []*queue[*group]{&g.removed, &g.idle, &g.occupied} {
		if q.front != nil {
			g.drop(q.front.owner)
			g.evicted++
			return
		}
	}
}

func (g *groups) drop(gr *group) {
	gr.queued.unlink()
	delete(g.byID, gr.id)
}

// resolve returns the path of a group, the container it belongs to and its
// pod, all empty when the group is not known.
func (g *groups) resolve(id uint64) (path, container string, pod Pod) {
	gr := g.byID[id]
	if gr == nil {
		return "", "", Pod{}
	}
	if gr.names != nil {
		pod = *gr.names
	}
	pod.UID = gr.pod
	return gr.path, gr.container, pod
}

// name notes the names of the pod of a group. It reports whether it did: the
// group has to be known, and its path has to name that pod.
func (g *groups) name(p *domain.Pod) bool {
	gr := g.byID[p.CgroupID]
	if gr == nil || gr.pod == "" || gr.pod != p.UID {
		return false
	}
	gr.names = &Pod{Namespace: p.Namespace, Name: p.Name, Container: p.Container}
	return true
}
