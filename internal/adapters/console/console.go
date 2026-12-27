/*
 * @file console.go
 * @brief Event sink for people: one readable line per event, with every string that came from the monitored
 *        system escaped before it reaches the terminal.
 * @author Santiago Caicedo
 */

// Package console prints events for a person reading a terminal.
package console

import (
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// timeLayout is the timestamp format of a line.
const timeLayout = "15:04:05.000000"

// errNoPayload is returned for an event that lacks the payload its kind names.
var errNoPayload = errors.New("event without the payload of its kind")

// maxShownLineage is how many processes of a lineage a line shows. The nearest
// ones say the most, and a line must stay readable.
const maxShownLineage = 16

// shortIDLen is how much of a container id is shown, as container tools do.
const shortIDLen = 12

// Processes answers where a process came from: the process itself, then the
// one that created it, and so on.
type Processes interface {
	Lineage(key domain.ProcKey) []proctable.Entry
}

// Writer prints one line per event.
type Writer struct {
	w     io.Writer
	loc   *time.Location
	only  map[domain.Kind]bool
	procs Processes
}

// NewWriter returns a Writer that prints every event to w with timestamps in
// loc.
func NewWriter(w io.Writer, loc *time.Location) *Writer {
	return &Writer{w: w, loc: loc}
}

// Only makes the Writer print just the given kinds of event and returns it. A
// machine forks and exits far more often than a person can read; the stream
// still carries everything, this only chooses what is shown.
func (c *Writer) Only(kinds ...domain.Kind) *Writer {
	c.only = make(map[domain.Kind]bool, len(kinds))
	for _, k := range kinds {
		c.only[k] = true
	}
	return c
}

// WithProcesses makes the Writer say, for every execution, where the process
// came from and which container it runs in, and returns it. procs is asked
// while an event is being printed and must by then know that event.
func (c *Writer) WithProcesses(procs Processes) *Writer {
	c.procs = procs
	return c
}

// Emit prints one event. Process names, paths and arguments are chosen by
// whoever runs the process, so they are always quoted: an escape sequence or a
// newline in a file name must not be able to rewrite the screen or forge a
// line.
func (c *Writer) Emit(ev domain.Event) error {
	if c.only != nil && !c.only[ev.Kind] {
		return nil
	}
	body, err := describe(ev)
	if err != nil {
		return err
	}
	if ev.Kind == domain.KindExec {
		body += c.origin(ev.Exec.Key)
	}
	_, err = fmt.Fprintf(c.w, "%s %s %s\n", ev.Time.In(c.loc).Format(timeLayout), ev.Kind, body)
	return err
}

// describe returns what a line says after its timestamp and kind.
func describe(ev domain.Event) (string, error) {
	switch {
	case ev.Kind == domain.KindExec && ev.Exec != nil:
		e, by := ev.Exec, ""
		if e.Helper {
			by = " by=kernel"
		}
		return fmt.Sprintf("%s file=%s%s%s args=%s%s%s stdio=%s",
			process(e.Process), quote(e.Filename), cut(e.FilenameTruncated), image(e.Filename, e.ExeName),
			quoteAll(e.Args), cut(e.ArgsTruncated), by, stdio(&e.Process)), nil
	case ev.Kind == domain.KindFork && ev.Fork != nil:
		return process(ev.Fork.Process) + " stdio=" + stdio(&ev.Fork.Process), nil
	case ev.Kind == domain.KindExit && ev.Exit != nil:
		e := ev.Exit
		if sig := e.Signal(); sig != 0 {
			return fmt.Sprintf("pid=%d signal=%d", e.Proc.PID, sig), nil
		}
		return fmt.Sprintf("pid=%d status=%d", e.Proc.PID, e.ExitStatus()), nil
	case ev.Kind == domain.KindSnapshot && ev.Snapshot != nil:
		s := ev.Snapshot
		if s.KernelThread {
			return process(s.Process) + " kernel-thread", nil
		}
		args := ""
		if len(s.Args) > 0 {
			args = " args=" + quoteAll(s.Args) + cut(s.ArgsTruncated)
		}
		return fmt.Sprintf("%s exe=%s%s stdio=%s", process(s.Process), quote(s.ExePath), args, stdio(&s.Process)), nil
	case ev.Kind == domain.KindCgroup && ev.Cgroup != nil:
		g := ev.Cgroup
		existing := ""
		if g.Existing {
			existing = " existing"
		}
		return fmt.Sprintf("id=%d path=%s%s%s", g.ID, quote(g.Path), cut(g.PathTruncated), existing), nil
	case ev.Kind == domain.KindCgroupGone && ev.CgroupGone != nil:
		return fmt.Sprintf("id=%d", ev.CgroupGone.ID), nil
	case ev.Kind == domain.KindLoss && ev.Loss != nil:
		return losses(ev.Loss), nil
	case ev.Kind == domain.KindHoldings && ev.Holdings != nil:
		return holdings(ev.Holdings), nil
	case ev.Kind == domain.KindCreds && ev.Creds != nil:
		return process(ev.Creds.Process) + change(ev.Creds), nil
	case ev.Kind == domain.KindCode && ev.Code != nil:
		return process(ev.Code.Process) + code(ev.Code), nil
	case ev.Kind == domain.KindHelpers && ev.Helpers != nil:
		return "paths=" + quoteAll(ev.Helpers.Paths), nil
	case ev.Kind == domain.KindRefused && ev.Refused != nil:
		return process(ev.Refused.Process) + refusal(ev.Refused) + " stdio=" + stdio(&ev.Refused.Process), nil
	case ev.Kind == domain.KindModule && ev.Module != nil:
		return process(ev.Module.Process) + module(ev.Module), nil
	case ev.Kind == domain.KindBPF && ev.BPF != nil:
		return process(ev.BPF.Process) + bpfProgram(ev.BPF), nil
	case ev.Kind == domain.KindAccount && ev.Account != nil:
		return process(ev.Account.Process) + account(ev.Account), nil
	case ev.Kind == domain.KindPod && ev.Pod != nil:
		p := ev.Pod
		return fmt.Sprintf("cgroup=%d", p.CgroupID) + pod(proctable.Pod{UID: p.UID, Namespace: p.Namespace, Name: p.Name, Container: p.Container}), nil
	default:
		return "", fmt.Errorf("%s %w", ev.Kind, errNoPayload)
	}
}

// origin returns the end of the line of an execution: the names of the
// processes it descends from, the oldest first, and its container. It is empty
// when nothing is known.
//
// A lineage that does not reach the first process of the machine starts with
// three dots: an ancestor was never seen, or was given up, and the chain must
// not look complete.
func (c *Writer) origin(key domain.ProcKey) string {
	if c.procs == nil {
		return ""
	}
	line := c.procs.Lineage(key)
	if len(line) == 0 {
		return ""
	}
	names := make([]string, len(line))
	for i := range line {
		names[i] = line[i].Comm
	}
	return ancestry(names, line[len(line)-1].Parent.IsZero()) + container(line[0].ContainerID) + pod(line[0].Pod)
}

// ancestry writes a lineage. names are those of a process and then of the
// processes it descends from; the oldest is written first.
func ancestry(names []string, complete bool) string {
	shown := names
	if len(shown) > maxShownLineage {
		shown, complete = shown[:maxShownLineage], false
	}

	var b strings.Builder
	b.WriteString(" lineage=[")
	if !complete {
		b.WriteString("... ")
	}
	for i, name := range slices.Backward(shown) {
		b.WriteString(quote(name))
		if i > 0 {
			b.WriteByte(' ')
		}
	}
	b.WriteByte(']')
	return b.String()
}

// container writes the short id of a container, or nothing when there is
// none. An id is only letters and digits: it is cut, and quoted like any other
// text of the watched system if it is not what it should be.
func container(id string) string {
	if len(id) < shortIDLen {
		return ""
	}
	return " container=" + plain(id[:shortIDLen])
}

// pod writes the pod of Kubernetes that a process runs in, after its
// container: the namespace, the name of the pod and the name that the pod
// gives the container. When the node did not say the names, the uid that the
// control group has is written in their place. It writes nothing for a process
// that is in no pod. The names come from the watched system and are quoted.
func pod(p proctable.Pod) string {
	switch {
	case p.UID == "":
		return ""
	case p.Name == "":
		return " pod_uid=" + quote(p.UID)
	case p.Container == "":
		return " namespace=" + quote(p.Namespace) + " pod=" + quote(p.Name)
	default:
		return " namespace=" + quote(p.Namespace) + " pod=" + quote(p.Name) + " container_name=" + quote(p.Container)
	}
}

// plain returns a word as it is when it is made of letters and digits only,
// and quoted otherwise.
func plain(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return quote(s)
		}
	}
	return s
}

// process returns the part of a line that every event about a process shares.
func process(p domain.Process) string {
	return fmt.Sprintf("pid=%d ppid=%d uid=%d euid=%d comm=%s", p.Key.PID, p.Parent.PID, p.UID, p.EUID, quote(p.Comm))
}

// losses says how many events of each kind were not reported, in a fixed order.
func losses(l *domain.Loss) string {
	parts := make([]string, 0, len(l.Lost))
	for kind, n := range l.Lost {
		parts = append(parts, fmt.Sprintf("%s=%d", kind, n))
	}
	slices.Sort(parts)
	return "events were lost: " + strings.Join(parts, " ")
}

// holdings sums up the answer to a question about who holds what. The open
// files themselves are in a recording; a line only says how much was asked and
// how much was found.
func holdings(h *domain.Holdings) string {
	if len(h.Files) == 0 && len(h.Procs) == 0 {
		return "asked=nothing"
	}
	return fmt.Sprintf("asked=%d file(s), %d process(es) found=%d open file(s)%s", len(h.Files), len(h.Procs), len(h.Held), cut(h.Truncated))
}

// maxCapsShown bounds how many capabilities a line names one by one.
const maxCapsShown = 6

// change writes what a change of credentials changed: the ids that are
// another number from now on, the capabilities the process holds that it was
// not permitted before, the depth of its user namespace when it is not the
// initial one, whether it happened in the execution of a program and which, and whether
// nobody made it and it was found later.
func change(c *domain.Creds) string {
	ids := []struct {
		name     string
		old, new uint32
	}{
		{"uid", c.Old.UID, c.New.UID}, {"euid", c.Old.EUID, c.New.EUID},
		{"suid", c.Old.SUID, c.New.SUID}, {"fsuid", c.Old.FSUID, c.New.FSUID},
		{"gid", c.Old.GID, c.New.GID}, {"egid", c.Old.EGID, c.New.EGID},
		{"sgid", c.Old.SGID, c.New.SGID}, {"fsgid", c.Old.FSGID, c.New.FSGID},
	}
	var changed []string
	for _, id := range ids {
		if id.old != id.new {
			changed = append(changed, fmt.Sprintf("%s=%d->%d", id.name, id.old, id.new))
		}
	}
	var b strings.Builder
	if len(changed) > 0 {
		b.WriteString(" ids=[" + strings.Join(changed, " ") + "]")
	}
	switch {
	case c.New.UserNSLevel != c.Old.UserNSLevel:
		fmt.Fprintf(&b, " userns_level=%d->%d", c.Old.UserNSLevel, c.New.UserNSLevel)
	case c.New.UserNSLevel != 0:
		fmt.Fprintf(&b, " userns_level=%d", c.New.UserNSLevel)
	}
	if got := c.Gained(); got != 0 {
		list := got.List()
		if len(list) > maxCapsShown {
			fmt.Fprintf(&b, " gained=[%d capabilities]", len(list))
		} else {
			names := make([]string, len(list))
			for i, capability := range list {
				names[i] = capability.String()
			}
			b.WriteString(" gained=[" + strings.Join(names, " ") + "]")
		}
	}
	if c.InExec {
		b.WriteString(" during=exec")
	}
	if c.ProgramPath != "" {
		b.WriteString(" program=" + quote(c.ProgramPath) + cut(c.ProgramPathTruncated))
	}
	switch {
	case c.Found && c.InPlace:
		b.WriteString(" found=written-over")
	case c.Found:
		b.WriteString(" found=replaced")
	}
	return b.String()
}

// code writes which file a process runs code from, who controls it, whether
// that is because of the execution of a program, and whether it is the kernel
// that started it.
func code(c *domain.Code) string {
	during := ""
	if c.Executed || c.InExec {
		during = " during=exec"
	}
	if c.Helper {
		during += " by=kernel"
	}
	return fmt.Sprintf(" code=%s%s owner=%d group=%d mode=%04o%s",
		quote(c.Path), cut(c.PathTruncated), c.Owner, c.Group, c.Mode&0o7777, during)
}

// module writes a module that the kernel took: its name, where it came from
// and what the kernel holds against it. The owner and the mode are those of
// the file, and they are left out when there was none.
func module(m *domain.Module) string {
	var b strings.Builder
	b.WriteString(" module=" + quote(m.Name))
	switch {
	case m.FromFile:
		fmt.Fprintf(&b, " from=%s%s owner=%d group=%d mode=%04o", quote(m.Path), cut(m.PathTruncated), m.Owner, m.Group, m.Mode&0o7777)
		switch {
		case m.Anonymous:
			b.WriteString(" file=anonymous")
		case m.Nameless:
			b.WriteString(" file=nameless")
		case m.Kept:
			b.WriteString(" file=kept")
		}
	case m.FromMemory:
		b.WriteString(" from=memory")
	default:
		b.WriteString(" from=unknown")
	}
	if held := taints(m.Taints); held != "" {
		b.WriteString(" taints=" + held)
	}
	switch {
	case m.Signed:
		b.WriteString(" signature=valid")
	case m.SigChecked:
		b.WriteString(" signature=none")
	}
	return b.String()
}

// taints writes what the kernel holds against a module, as words for the bits
// that the rules read and as a number for the rest.
func taints(held uint64) string {
	var words []string
	for _, t := range []struct {
		bit  uint64
		name string
	}{{domain.TaintOutOfTree, "out-of-tree"}, {domain.TaintUnsigned, "unsigned"}, {domain.TaintForced, "forced"}} {
		if held&t.bit != 0 {
			words = append(words, t.name)
			held &^= t.bit
		}
	}
	if held != 0 {
		words = append(words, fmt.Sprintf("%#x", held))
	}
	return strings.Join(words, ",")
}

// bpfProgram writes a BPF program that the kernel took: its number, its type
// by name when it has one here, the name its loader gave it and the function
// of the kernel it is for.
func bpfProgram(p *domain.BPFProgram) string {
	kind := domain.BPFTypeName(p.Type)
	if kind == "" {
		kind = fmt.Sprintf("type(%d)", p.Type)
	}
	out := fmt.Sprintf(" bpf=%d type=%s", p.ID, kind)
	if p.Name != "" {
		out += " name=" + quote(p.Name)
	}
	if p.AttachTo != "" {
		out += " attach_to=" + quote(p.AttachTo)
	}
	return out
}

// account writes a change to a file of the directories where the accounts are:
// which file, how, the other name when there is one, and whose the file is.
// The owner and the mode are left out for a symbolic link, which has no file
// yet.
func account(c *domain.AccountChange) string {
	var b strings.Builder
	fmt.Fprintf(&b, " changed=%s%s how=%s", quote(c.Path()), cut(c.NameTruncated), c.How)
	if c.Created {
		b.WriteString(" created")
	}
	if c.WriteOnly {
		b.WriteString(" write-only")
	}
	if c.Mapped {
		b.WriteString(" mapped")
	}
	if c.Other != "" {
		fmt.Fprintf(&b, " other=%s%s", quote(c.Other), cut(c.OtherTruncated))
	}
	if !c.File.IsZero() {
		fmt.Fprintf(&b, " owner=%d group=%d mode=%04o links=%d", c.Owner, c.Group, c.Mode&0o7777, c.Links)
	}
	return b.String()
}

// refusal writes which file a process was not let run, the name of that file
// when the path does not end in it, and whether it was refused for what the
// file is, for what the program that asked is, or for both.
func refusal(r *domain.Refused) string {
	because := "asker"
	switch {
	case r.ByFile && r.ByAsker:
		because = "file,asker"
	case r.ByFile:
		because = "file"
	}
	return fmt.Sprintf(" refused=%s%s%s because=%s", quote(r.Filename), cut(r.FilenameTruncated), image(r.Filename, r.Name), because)
}

// image returns the field that names the file a process runs, when the path it
// was started by does not end in that name: a link, or a script, whose image
// is its interpreter. It is empty when the path already says it.
func image(filename, name string) string {
	if name == "" || name == path.Base(filename) {
		return ""
	}
	return " image=" + quote(name)
}

// cut returns the marker shown after a value that did not fit in its record.
func cut(truncated bool) string {
	if truncated {
		return " (truncated)"
	}
	return ""
}

// quoteAll quotes every element of a list.
func quoteAll(list []string) string {
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = quote(s)
	}
	return "[" + strings.Join(quoted, " ") + "]"
}

// quote returns s as a double-quoted string in which control characters,
// invisible formatting characters and invalid UTF-8 are escaped.
func quote(s string) string {
	return strconv.Quote(s)
}
