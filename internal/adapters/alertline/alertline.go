/*
 * @file alertline.go
 * @brief What the formats that write alerts for other tools share: the text, the ids and the length of a line.
 * @author Santiago Caicedo
 */

// Package alertline has what the writers of alerts for other tools have in
// common. Each of them writes one JSON object per line with the names of a
// schema of its own. What does not depend on the schema is here: how text of
// the watched system is written, the id of a process, and how long a line may
// be.
package alertline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/adapters/asciijson"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Origin says where alerts come from. The machine is not known in a replay: a
// recording does not say on which one it was made.
type Origin struct {
	// Version is that of the sensor.
	Version string
	// Run is an id that no other run of the sensor has.
	Run string
	// Hostname is the name of the machine and BootID the id that the kernel
	// made for itself when it started.
	Hostname string
	BootID   string
}

// Entity returns the id of a process, which no other one has. The kernel uses
// a pid again, and never with the same start while the machine is up. The id
// of the boot makes it different from those of other machines and other days,
// when it is known.
func (o Origin) Entity(key domain.ProcKey) string {
	id := fmt.Sprintf("%d-%d", key.PID, key.StartNs)
	if o.BootID != "" {
		id = o.BootID + "-" + id
	}
	return id
}

// Text is a string that can come from the watched system. It is written in
// printable ASCII only. A byte that is not part of a valid character is lost:
// the tools that read this take text and nothing else. A recording keeps it.
type Text string

// MarshalJSON implements json.Marshaler.
func (t Text) MarshalJSON() ([]byte, error) {
	s := strings.ToValidUTF8(string(t), string(utf8.RuneError))
	return asciijson.AppendString(make([]byte, 0, len(s)+2), s), nil
}

// Texts converts a list of strings.
func Texts(list []string) []Text {
	if len(list) == 0 {
		return nil
	}
	out := make([]Text, len(list))
	for i, s := range list {
		out[i] = Text(s)
	}
	return out
}

// MaxLine is the length that a line does not reach. The journal of systemd
// breaks one of 48 KiB in two, and neither half is JSON. Whoever is watched
// could bring that about, with many processes one under the other and names
// that are written as escapes, and no tool would take the alert.
const MaxLine = 40 << 10

// Encode returns a value as one line of JSON.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return buf.Bytes(), err
}

// Lists is a document with the two lists whose length the watched system
// chooses: the processes that the subject descends from, and the relays.
type Lists interface {
	// Ancestors and Relays say how many of each there are. The subject counts
	// as an ancestor where it is in the list.
	Ancestors() int
	Relays() int
	// DropAncestor takes out the farthest ancestor, and DropRelay the last
	// relay. Each counts it as left out and returns what it took out: one
	// value for each place of the document that it was in.
	DropAncestor() []any
	DropRelay() []any
}

// Line returns a document as one line. One that would be too long is made
// shorter first.
func Line(doc Lists) ([]byte, error) {
	line, err := Encode(doc)
	if err != nil || len(line) <= MaxLine {
		return line, err
	}
	if err := Shorten(doc, len(line)-MaxLine); err != nil {
		return nil, err
	}
	return Encode(doc)
}

// Shorten takes at least that many bytes out of the document, or as many as it
// can. It leaves out the farthest ancestors and the last relays, from the
// longer of the two lists first. They are the only parts whose number the
// watched system chooses. One of each stays.
func Shorten(doc Lists, bytes int) error {
	for bytes > 0 {
		var gone []any
		ancestors, relays := doc.Ancestors(), doc.Relays()
		switch {
		case relays > 1 && relays > ancestors:
			gone = doc.DropRelay()
		case ancestors > 1:
			gone = doc.DropAncestor()
		default:
			return nil
		}
		for _, part := range gone {
			// With the line break, which counts for the comma.
			out, err := Encode(part)
			if err != nil {
				return err
			}
			bytes -= len(out)
		}
	}
	return nil
}

// RuleName returns the name of a rule in words, or its id if it has none.
func RuleName(r detect.Rule) string {
	if name := r.Info().Name; name != "" {
		return name
	}
	return string(r)
}

// Message says in one line what an alert is about.
func Message(a *detect.Alert) Text {
	return Text(fmt.Sprintf("%s: %s (pid %d): %s", RuleName(a.Rule), a.Process.Comm, a.Process.Key.PID, strings.Join(a.Reasons, "; ")))
}

// LossMessage says in one line how many events were lost.
func LossMessage(loss *domain.Loss) Text {
	return Text(fmt.Sprintf("the sensor lost %d event(s)", loss.Total()))
}

// Executable returns the absolute path of the program that the subject runs,
// or nothing when it is not known. It is the path that was executed, as in the
// lineage. For a link or a script it is that of the link or the script, and
// the name of the file that it led to is written apart.
func Executable(a *detect.Alert) string {
	switch {
	case a.Filename == "":
		return a.ExePath
	case path.IsAbs(a.Filename) && !a.FilenameTruncated:
		return a.Filename
	default:
		return ""
	}
}

// MaxImage is how much of the path of a program is written. The kernel programs
// keep less of one. The path of a program that ran before the sensor comes from
// /proc, and there it can be of 4 KiB.
const MaxImage = 512

// Image returns the path of a program. Of one that is too long it is the end,
// with the mark of a path whose beginning is missing.
func Image(name string) Text {
	if over := len(name) - MaxImage; over > 0 {
		return Absolute(name[over:], true)
	}
	return Text(name)
}

// Absolute returns a path, with a mark at the beginning when the start of it is
// missing.
func Absolute(name string, truncated bool) Text {
	if truncated {
		name = ".../" + name
	}
	return Text(name)
}

// ID writes the id of a user or of a group as text.
func ID(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

// Inode writes the number of a file as text.
func Inode(f domain.FileID) string { return strconv.FormatUint(f.Ino, 10) }

// Mode writes the permissions of a file as text, in octal.
func Mode(bits uint32) string { return fmt.Sprintf("%04o", bits&0o7777) }

// Kubernetes is how the orchestrator of a pod is called, and PodResource what
// a pod is among the things that it runs.
const (
	Kubernetes  = "kubernetes"
	PodResource = "pod"
)

// Transports are the names of the protocols, by the number they have in IP.
var Transports = map[uint16]string{6: "tcp", 17: "udp", 132: "sctp", 262: "mptcp"}

// SocketTo returns the socket of the subject, or of one of its relays, that has
// the given remote end.
func SocketTo(a *detect.Alert, peer netip.AddrPort) (domain.Socket, bool) {
	for i := range a.Process.Stdio {
		if s := a.Process.Stdio[i].Sock; s.Remote == peer {
			return s, true
		}
	}
	for i := range a.Relays {
		if s := a.Relays[i].Socket; s.Remote == peer {
			return s, true
		}
	}
	return domain.Socket{}, false
}

// Address returns the address of one end of a connection as text.
func Address(at netip.AddrPort) string {
	return at.Addr().Unmap().WithZone("").String()
}

// Incident says which incident an alert belongs to, and what happened to it.
type Incident struct {
	ID      uint64   `json:"id"`
	Change  string   `json:"change"`
	Rules   []string `json:"rules"`
	Signals uint64   `json:"signals"`
	// Refusals is how many executions were refused in the incident.
	Refusals uint64 `json:"refusals,omitempty"`
	// Times is how many alerts have said exactly the same.
	Times uint64 `json:"times,omitempty"`
	Root  string `json:"root_entity_id"`
}

// IncidentOf returns the incident of an alert.
func (o Origin) IncidentOf(a *detect.Alert) *Incident {
	out := &Incident{ID: a.Incident, Change: a.Change.String(), Signals: a.Signals, Refusals: a.Refusals, Times: a.Times, Root: o.Entity(a.Root)}
	for _, r := range a.Rules {
		out.Rules = append(out.Rules, string(r))
	}
	return out
}

// Refused is an execution that the sensor did not let happen. File is the path
// as the process gave it, and Image the name of the file that it led to.
type Refused struct {
	File          Text `json:"file"`
	FileTruncated bool `json:"file_truncated,omitempty"`
	Image         Text `json:"image,omitempty"`
	// ByFile says that the file is named like a shell, and ByAsker that the
	// program that asked for it is.
	ByFile  bool `json:"by_file"`
	ByAsker bool `json:"by_asker"`
}

// RefusedOf returns the execution that an alert says was refused, or nil when
// it says no such thing.
func RefusedOf(a *detect.Alert) *Refused {
	r := a.Refused
	if r == nil {
		return nil
	}
	return &Refused{File: Text(r.Filename), FileTruncated: r.FilenameTruncated, Image: Text(r.Name), ByFile: r.ByFile, ByAsker: r.ByAsker}
}

// AskedBy is the program that asked for the execution that an alert is about:
// the one that the process ran until then. The file that was executed has no
// name, and this is the one that an exception names.
type AskedBy struct {
	Name       Text   `json:"name,omitempty"`
	Executable Text   `json:"executable,omitempty"`
	Inode      string `json:"inode"`
	// LayerInode is that of the file in its layer, for a program on an overlay.
	LayerInode string `json:"layer_inode,omitempty"`
}

// AskedByOf returns the program that asked for the execution that an alert is
// about, or nil when the alert is about something else or it is not known.
func AskedByOf(a *detect.Alert) *AskedBy {
	if a.Asker == nil {
		return nil
	}
	out := &AskedBy{Name: Text(a.Asker.ExeName), Executable: Image(a.Asker.ExePath), Inode: Inode(a.Asker.Exe)}
	if !a.Asker.ExeLayer.IsZero() {
		out.LayerInode = Inode(a.Asker.ExeLayer)
	}
	return out
}

// Module is a module that a process put into the kernel. Where the file it was
// read from is, and who it belongs to, is in the file of the alert.
type Module struct {
	Name Text `json:"name"`
	// From is where the kernel got it: file, memory, or unknown when the
	// sensor did not see it.
	From string `json:"from"`
	// File says what kind of file it was, when that says something: kept,
	// with the modules of the running kernel, nameless, with no name in any
	// directory, or anonymous, never in one.
	File string `json:"file,omitempty"`
	// Taints is what the kernel holds against the module: out-of-tree,
	// unsigned and forced by name, and the rest of its bits as one number.
	Taints []string `json:"taints,omitempty"`
	// Signature is valid when the kernel verified one, none when it checks
	// them and found none, and left out on a kernel that does not check.
	Signature string `json:"signature,omitempty"`
	// Release is that of the running kernel.
	Release Text `json:"kernel_release,omitempty"`
}

// ModuleOf returns the module that an alert is about, or nil when it is about
// something else.
func ModuleOf(a *detect.Alert) *Module {
	m := a.Module
	if m == nil {
		return nil
	}
	out := &Module{Name: Text(m.Name), From: "unknown", Release: Text(m.Release)}
	switch {
	case m.FromFile:
		out.From = "file"
		switch {
		case m.Anonymous:
			out.File = "anonymous"
		case m.Nameless:
			out.File = "nameless"
		case m.Kept:
			out.File = "kept"
		}
	case m.FromMemory:
		out.From = "memory"
	}
	rest := m.Taints
	for _, t := range []struct {
		bit  uint64
		name string
	}{{domain.TaintOutOfTree, "out-of-tree"}, {domain.TaintUnsigned, "unsigned"}, {domain.TaintForced, "forced"}} {
		if rest&t.bit != 0 {
			out.Taints = append(out.Taints, t.name)
			rest &^= t.bit
		}
	}
	if rest != 0 {
		out.Taints = append(out.Taints, fmt.Sprintf("%#x", rest))
	}
	switch {
	case m.Signed:
		out.Signature = "valid"
	case m.SigChecked:
		out.Signature = "none"
	}
	return out
}

// BPFProgram is a BPF program that a process loaded into the kernel.
type BPFProgram struct {
	ID uint32 `json:"id"`
	// Type is the name of its type, or type(N) for one that has none here.
	Type string `json:"type"`
	Name Text   `json:"name,omitempty"`
	// AttachTo is the function of the kernel that it is for, when it said one.
	AttachTo     Text   `json:"attach_to,omitempty"`
	Instructions uint32 `json:"instructions,omitempty"`
}

// BPFProgramOf returns the BPF program that an alert is about, or nil when it
// is about something else.
func BPFProgramOf(a *detect.Alert) *BPFProgram {
	p := a.BPF
	if p == nil {
		return nil
	}
	kind := domain.BPFTypeName(p.Type)
	if kind == "" {
		kind = fmt.Sprintf("type(%d)", p.Type)
	}
	return &BPFProgram{ID: p.ID, Type: kind, Name: Text(p.Name), AttachTo: Text(p.AttachTo), Instructions: p.Insns}
}

// Account is a change to a file that says who may log in or who may become
// root. Who the file belongs to is in the file of the alert.
type Account struct {
	// Path is where the file is on the machine.
	Path Text `json:"path"`
	// How is the way it was changed: opened, written, cut, renamed, linked,
	// symlinked or linked-out.
	How string `json:"how"`
	// Created says that the open made the file, WriteOnly that it was only
	// to write, and Mapped that the file was mapped to be written through
	// memory.
	Created   bool `json:"created,omitempty"`
	WriteOnly bool `json:"write_only,omitempty"`
	Mapped    bool `json:"mapped,omitempty"`
	// Other is the name that the file had before, the name that it was given,
	// or where a symbolic link leads.
	Other Text `json:"other,omitempty"`
}

// AccountOf returns the change to a file of the accounts that an alert is
// about, or nil when it is about something else.
func AccountOf(a *detect.Alert) *Account {
	c := a.Account
	if c == nil {
		return nil
	}
	other := c.Other
	if c.OtherTruncated {
		other += "..."
	}
	return &Account{
		Path:      AccountPath(c),
		How:       c.How.String(),
		Created:   c.Created,
		WriteOnly: c.WriteOnly,
		Mapped:    c.Mapped,
		Other:     Text(other),
	}
}

// AccountPath returns where a file of the accounts is. A name that was cut
// gives a path that says so.
func AccountPath(c *domain.AccountChange) Text {
	if c.NameTruncated {
		return Text(c.Path() + "...")
	}
	return Text(c.Path())
}

// RefusedPath returns the path of the file that was refused, or nothing when
// the process gave one that is relative or cut: written as a path it would
// name another file.
func RefusedPath(r *domain.Refused) Text {
	if path.IsAbs(r.Filename) && !r.FilenameTruncated {
		return Text(r.Filename)
	}
	return ""
}

// Stdio returns what the standard descriptors of the subject were.
func Stdio(a *detect.Alert) []string {
	var out []string
	for i := range a.Process.Stdio {
		out = append(out, a.Process.Stdio[i].Type().String())
	}
	return out
}

// Credentials are those of a process before and after a change.
type Credentials struct {
	Old Credential `json:"old"`
	New Credential `json:"new"`
	// Gained are the capabilities of the machine that are in the new ones and
	// were not permitted before.
	Gained []string `json:"gained,omitempty"`
	// How the new ones came: the execution of a program, or nobody installed
	// them, in the same object of the kernel or in another one.
	DuringExec  bool `json:"during_exec,omitempty"`
	Found       bool `json:"found,omitempty"`
	WrittenOver bool `json:"written_over,omitempty"`
}

// Credential is one set of credentials.
type Credential struct {
	UID          IDs      `json:"uid"`
	GID          IDs      `json:"gid"`
	Effective    []string `json:"effective_capabilities"`
	Permitted    []string `json:"permitted_capabilities"`
	UserNSLevel  uint32   `json:"user_namespace_depth"`
	UserNSNumber uint32   `json:"user_namespace"`
}

// IDs are the four ids of a user, or of a group, that a process has.
type IDs struct {
	Real       uint32 `json:"real"`
	Effective  uint32 `json:"effective"`
	Saved      uint32 `json:"saved"`
	Filesystem uint32 `json:"filesystem"`
}

// CredentialsOf returns a change of credentials.
func CredentialsOf(c *domain.Creds) *Credentials {
	return &Credentials{
		Old: credentialOf(&c.Old), New: credentialOf(&c.New), Gained: names(c.Gained()),
		DuringExec: c.InExec, Found: c.Found, WrittenOver: c.Found && c.InPlace,
	}
}

// credentialOf returns one set of credentials.
func credentialOf(c *domain.Cred) Credential {
	return Credential{
		UID:          IDs{Real: c.UID, Effective: c.EUID, Saved: c.SUID, Filesystem: c.FSUID},
		GID:          IDs{Real: c.GID, Effective: c.EGID, Saved: c.SGID, Filesystem: c.FSGID},
		Effective:    names(c.Effective),
		Permitted:    names(c.Permitted),
		UserNSLevel:  c.UserNSLevel,
		UserNSNumber: c.UserNS,
	}
}

// names returns the names of the capabilities of a set.
func names(set domain.CapSet) []string {
	out := make([]string, 0, set.Len())
	for _, c := range set.List() {
		out = append(out, c.String())
	}
	return out
}

// Count is how many events of a kind there were.
type Count struct {
	Kind  string `json:"kind"`
	Count uint64 `json:"count"`
}

// ByKind returns the sum of some counts, and each of them in a stable order.
func ByKind(counts map[domain.Kind]uint64) (total uint64, list []Count) {
	for _, kind := range slices.Sorted(maps.Keys(counts)) {
		if n := counts[kind]; n != 0 {
			total += n
			list = append(list, Count{Kind: kind.String(), Count: n})
		}
	}
	return total, list
}
