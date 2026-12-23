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
	queued    item[*group]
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

// resolve returns the path of a group and the container it belongs to, both
// empty when the group is not known.
func (g *groups) resolve(id uint64) (path, container string) {
	gr := g.byID[id]
	if gr == nil {
		return "", ""
	}
	whole := gr.path
	if gr.truncated {
		// The last component was cut short, so what is left of it may look
		// like an id that it is not.
		whole = parentPath(whole)
	}
	return gr.path, ContainerID(whole)
}
