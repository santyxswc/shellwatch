/*
 * @file document.go
 * @brief The form of an alert in the Elastic Common Schema: which field holds what.
 * @author Santiago Caicedo
 */

package ecs

import (
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/adapters/asciijson"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// product is the name of the sensor in the fields that ask who says so, and
// the one that its own fields are under.
const product = "shellwatch"

// framework is the name that the schema wants for the source of the ids of the
// techniques.
const framework = "MITRE ATT&CK"

// text is a string that can come from the watched system. It is written in
// printable ASCII only. A byte that is not part of a valid character is lost:
// the tools that read this take text and nothing else. A recording keeps it.
type text string

// MarshalJSON implements json.Marshaler.
func (t text) MarshalJSON() ([]byte, error) {
	s := strings.ToValidUTF8(string(t), string(utf8.RuneError))
	return asciijson.AppendString(make([]byte, 0, len(s)+2), s), nil
}

// texts converts a list of strings.
func texts(list []string) []text {
	if len(list) == 0 {
		return nil
	}
	out := make([]text, len(list))
	for i, s := range list {
		out[i] = text(s)
	}
	return out
}

// document is one line. The names under every field but the last are those of
// the schema.
type document struct {
	Timestamp   string     `json:"@timestamp"`
	Message     text       `json:"message"`
	ECS         ecsFields  `json:"ecs"`
	Event       event      `json:"event"`
	Agent       agent      `json:"agent"`
	Host        *host      `json:"host,omitempty"`
	Rule        *rule      `json:"rule,omitempty"`
	Threat      *threat    `json:"threat,omitempty"`
	User        *user      `json:"user,omitempty"`
	Process     *process   `json:"process,omitempty"`
	File        *file      `json:"file,omitempty"`
	Network     *network   `json:"network,omitempty"`
	Source      *endpoint  `json:"source,omitempty"`
	Destination *endpoint  `json:"destination,omitempty"`
	Container   *container `json:"container,omitempty"`
	Shellwatch  ownFields  `json:"shellwatch"`
}

type ecsFields struct {
	Version string `json:"version"`
}

type event struct {
	Kind     string   `json:"kind"`
	Category []string `json:"category,omitempty"`
	Type     []string `json:"type,omitempty"`
	Action   string   `json:"action"`
	Code     string   `json:"code,omitempty"`
	Severity int      `json:"severity,omitempty"`
	Reason   text     `json:"reason,omitempty"`
	Module   string   `json:"module"`
	Dataset  string   `json:"dataset"`
	ID       string   `json:"id,omitempty"`
	Sequence uint64   `json:"sequence"`
}

type agent struct {
	Type        string `json:"type"`
	Version     string `json:"version,omitempty"`
	EphemeralID string `json:"ephemeral_id,omitempty"`
}

type host struct {
	Hostname text  `json:"hostname,omitempty"`
	Boot     *boot `json:"boot,omitempty"`
}

type boot struct {
	ID text `json:"id"`
}

type rule struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Ruleset     string `json:"ruleset"`
}

type threat struct {
	Framework string    `json:"framework"`
	Technique technique `json:"technique"`
}

type technique struct {
	ID           []string      `json:"id"`
	Subtechnique *subtechnique `json:"subtechnique,omitempty"`
}

type subtechnique struct {
	ID []string `json:"id"`
}

// user is one of the users of a process. Effective is who it acts as, which
// after a change of credentials is who it becomes.
type user struct {
	ID        string `json:"id"`
	Effective *user  `json:"effective,omitempty"`
}

type process struct {
	PID         uint32   `json:"pid"`
	EntityID    string   `json:"entity_id"`
	Name        text     `json:"name,omitempty"`
	Executable  text     `json:"executable,omitempty"`
	Args        []text   `json:"args,omitempty"`
	ArgsCount   int      `json:"args_count,omitempty"`
	CommandLine text     `json:"command_line,omitempty"`
	Start       string   `json:"start,omitempty"`
	User        *user    `json:"user,omitempty"`
	RealUser    *user    `json:"real_user,omitempty"`
	Parent      *process `json:"parent,omitempty"`
}

type file struct {
	Path  text   `json:"path,omitempty"`
	Inode string `json:"inode"`
	UID   string `json:"uid"`
	GID   string `json:"gid"`
	Mode  string `json:"mode"`
}

type network struct {
	Transport string `json:"transport,omitempty"`
	Type      string `json:"type"`
}

type endpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

type container struct {
	ID text `json:"id"`
}

// ownFields are the ones that the schema has no name for.
type ownFields struct {
	Severity      string    `json:"severity,omitempty"`
	Incident      *incident `json:"incident,omitempty"`
	Reasons       []text    `json:"reasons,omitempty"`
	Trigger       string    `json:"trigger,omitempty"`
	File          text      `json:"file,omitempty"`
	Image         text      `json:"image,omitempty"`
	FileTruncated bool      `json:"file_truncated,omitempty"`
	ArgsTruncated bool      `json:"args_truncated,omitempty"`
	Stdio         []string  `json:"stdio,omitempty"`
	Relays        []relay   `json:"relays,omitempty"`
	// RelaysLeftOut is how many relays are missing at the end of Relays because
	// the line was too long.
	RelaysLeftOut int          `json:"relays_left_out,omitempty"`
	Credentials   *credentials `json:"credentials,omitempty"`
	// Program is the one whose execution changed the credentials.
	Program         text       `json:"program,omitempty"`
	StartedByKernel bool       `json:"started_by_kernel,omitempty"`
	Cgroup          text       `json:"cgroup,omitempty"`
	Lineage         []ancestor `json:"lineage,omitempty"`
	LineageComplete bool       `json:"lineage_complete,omitempty"`
	// LineageLeftOut is how many ancestors are missing at the end of Lineage
	// because the line was too long.
	LineageLeftOut int      `json:"lineage_left_out,omitempty"`
	Lost           []lost   `json:"lost,omitempty"`
	Metrics        *metrics `json:"metrics,omitempty"`
}

type incident struct {
	ID      uint64   `json:"id"`
	Change  string   `json:"change"`
	Rules   []string `json:"rules"`
	Signals uint64   `json:"signals"`
	// Times is how many alerts have said exactly the same.
	Times uint64 `json:"times,omitempty"`
	Root  string `json:"root_entity_id"`
}

type ancestor struct {
	PID        uint32 `json:"pid"`
	EntityID   string `json:"entity_id"`
	Name       text   `json:"name,omitempty"`
	Executable text   `json:"executable,omitempty"`
	// LayerInode is the inode of the file in the layer of a container image
	// that the program comes from. It is what an exception for it names.
	LayerInode string `json:"layer_inode,omitempty"`
}

type relay struct {
	ancestor
	Input       bool      `json:"input"`
	Output      bool      `json:"output"`
	InputVia    string    `json:"input_via_entity_id,omitempty"`
	OutputVia   string    `json:"output_via_entity_id,omitempty"`
	Source      *endpoint `json:"source,omitempty"`
	Destination *endpoint `json:"destination,omitempty"`
}

type credentials struct {
	Old credential `json:"old"`
	New credential `json:"new"`
	// Gained are the capabilities of the machine that are in the new ones and
	// were not permitted before.
	Gained []string `json:"gained,omitempty"`
	// How the new ones came: the execution of a program, or nobody installed
	// them, in the same object of the kernel or in another one.
	DuringExec  bool `json:"during_exec,omitempty"`
	Found       bool `json:"found,omitempty"`
	WrittenOver bool `json:"written_over,omitempty"`
}

type credential struct {
	UID          ids      `json:"uid"`
	GID          ids      `json:"gid"`
	Effective    []string `json:"effective_capabilities"`
	Permitted    []string `json:"permitted_capabilities"`
	UserNSLevel  uint32   `json:"user_namespace_depth"`
	UserNSNumber uint32   `json:"user_namespace"`
}

type ids struct {
	Real       uint32 `json:"real"`
	Effective  uint32 `json:"effective"`
	Saved      uint32 `json:"saved"`
	Filesystem uint32 `json:"filesystem"`
}

type lost struct {
	Kind  string `json:"kind"`
	Count uint64 `json:"count"`
}

// severities are the numbers for event.severity. The schema leaves the scale to
// the source. These are the ones that Elastic gives to its own four levels.
var severities = map[detect.Severity]int{
	detect.SeverityLow:      21,
	detect.SeverityMedium:   47,
	detect.SeverityHigh:     73,
	detect.SeverityCritical: 99,
}

// base returns a document with what all of them have.
func (w *Writer) base(at time.Time) *document {
	doc := &document{
		Timestamp: stamp(at),
		ECS:       ecsFields{Version: SchemaVersion},
		Event:     event{Module: product},
		Agent:     agent{Type: product, Version: w.origin.Version, EphemeralID: w.origin.Run},
	}
	if w.origin.Hostname != "" || w.origin.BootID != "" {
		doc.Host = &host{Hostname: text(w.origin.Hostname)}
		if w.origin.BootID != "" {
			doc.Host.Boot = &boot{ID: text(w.origin.BootID)}
		}
	}
	return doc
}

// alert returns the document of an alert.
func (w *Writer) alert(a *detect.Alert) *document {
	info := a.Rule.Info()
	doc := w.base(a.Time)
	doc.Message = text(fmt.Sprintf("%s: %s (pid %d): %s", ruleName(a.Rule), a.Process.Comm, a.Process.Key.PID, strings.Join(a.Reasons, "; ")))
	doc.Event.Kind = "alert"
	doc.Event.Category = []string{"intrusion_detection", "process"}
	doc.Event.Type = []string{"info"}
	doc.Event.Dataset = product + ".alert"
	doc.Event.Action = "incident-" + a.Change.String()
	doc.Event.Code = string(a.Rule)
	doc.Event.Severity = severities[a.Severity]
	doc.Event.Reason = text(strings.Join(a.Reasons, "; "))
	doc.Rule = &rule{ID: string(a.Rule), Name: info.Name, Description: info.Summary, Ruleset: product}
	doc.Threat = threatOf(info.Techniques)
	doc.Process = w.subject(a)
	doc.User = &user{ID: id(a.Process.UID), Effective: &user{ID: id(a.Process.EUID)}}
	if a.Creds != nil {
		doc.User = &user{ID: id(a.Creds.Old.UID), Effective: &user{ID: id(a.Creds.New.EUID)}}
	}
	doc.File = fileOf(a)
	doc.connection(a)
	if a.Container != "" {
		doc.Container = &container{ID: text(a.Container)}
	}
	doc.Shellwatch = w.own(a)
	return doc
}

// loss returns the document of an event that says that others were lost.
func (w *Writer) loss(ev domain.Event) *document {
	doc := w.base(ev.Time)
	doc.Message = text(fmt.Sprintf("the sensor lost %d event(s)", ev.Loss.Total()))
	doc.Event.Kind = "event"
	// It is of no category: it is about the sensor. But whoever filters by
	// severity has to see it.
	doc.Event.Severity = severities[detect.SeverityMedium]
	doc.Event.Dataset = product + ".loss"
	doc.Event.Action = "events-lost"
	_, doc.Shellwatch.Lost = byKind(ev.Loss.Lost)
	return doc
}

// ruleName returns the name of a rule in words, or its id if it has none.
func ruleName(r detect.Rule) string {
	if name := r.Info().Name; name != "" {
		return name
	}
	return string(r)
}

// stamp writes an instant as the schema wants it.
func stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// threatOf returns the techniques of a rule. One with a dot is a part of
// another, and the schema has a place for each.
func threatOf(techniques []string) *threat {
	if len(techniques) == 0 {
		return nil
	}
	t := &threat{Framework: framework}
	for _, id := range techniques {
		whole, _, isPart := strings.Cut(id, ".")
		t.Technique.ID = appendNew(t.Technique.ID, whole)
		if isPart {
			if t.Technique.Subtechnique == nil {
				t.Technique.Subtechnique = &subtechnique{}
			}
			t.Technique.Subtechnique.ID = appendNew(t.Technique.Subtechnique.ID, id)
		}
	}
	return t
}

// appendNew appends a string that is not in the list.
func appendNew(list []string, s string) []string {
	for _, have := range list {
		if have == s {
			return list
		}
	}
	return append(list, s)
}

// entity returns the id of a process, which no other one has. The kernel uses
// a pid again, and never with the same start while the machine is up. The id
// of the boot makes it different from those of other machines and other days,
// when it is known.
func (w *Writer) entity(key domain.ProcKey) string {
	id := fmt.Sprintf("%d-%d", key.PID, key.StartNs)
	if w.origin.BootID != "" {
		id = w.origin.BootID + "-" + id
	}
	return id
}

// subject returns the process that an alert is about. For a change of
// credentials its users are the new ones: the change is what the alert says
// that happened, and a search for what runs as root has to find it.
func (w *Writer) subject(a *detect.Alert) *process {
	p := &a.Process
	out := &process{
		PID:         p.Key.PID,
		EntityID:    w.entity(p.Key),
		Name:        text(p.Comm),
		Executable:  image(executable(a)),
		Args:        texts(a.Args),
		ArgsCount:   len(a.Args),
		CommandLine: text(strings.Join(a.Args, " ")),
		User:        &user{ID: id(p.EUID)},
		RealUser:    &user{ID: id(p.UID)},
	}
	if a.ArgsTruncated {
		out.ArgsCount = 0
	}
	if a.Creds != nil {
		out.User.ID, out.RealUser.ID = id(a.Creds.New.EUID), id(a.Creds.New.UID)
	}
	// The start is a reading of the clock of the event, which began when the
	// machine did.
	if start := p.Key.StartNs; start != 0 && start <= a.BootNs {
		out.Start = stamp(a.Time.Add(-time.Duration(a.BootNs - start))) //nolint:gosec // less than the time the machine has been up
	}
	if !p.Parent.IsZero() {
		out.Parent = &process{PID: p.Parent.PID, EntityID: w.entity(p.Parent)}
		if len(a.Lineage) > 1 && a.Lineage[1].Key == p.Parent {
			out.Parent.Name, out.Parent.Executable = text(a.Lineage[1].Comm), image(a.Lineage[1].ExePath)
		}
	}
	return out
}

// executable returns the absolute path of the program that the subject runs,
// or nothing when it is not known. It is the path that was executed, as in the
// lineage. For a link or a script it is that of the link or the script, and
// shellwatch.image has the name of the file that it led to.
func executable(a *detect.Alert) string {
	switch {
	case a.Filename == "":
		return a.ExePath
	case path.IsAbs(a.Filename) && !a.FilenameTruncated:
		return a.Filename
	default:
		return ""
	}
}

// fileOf returns the file that an alert is about: the one with the code that
// the process is going to run, or the program that gave it its privileges.
func fileOf(a *detect.Alert) *file {
	switch {
	case a.Code != nil:
		c := a.Code
		return &file{Path: absolute(c.Path, c.PathTruncated), Inode: inode(c.File), UID: id(c.Owner), GID: id(c.Group), Mode: mode(c.Mode)}
	case a.Creds != nil && a.Rule == detect.UntrustedProgram:
		c := a.Creds
		p := &c.Program
		return &file{Path: absolute(c.ProgramPath, c.ProgramPathTruncated), Inode: inode(p.File), UID: id(p.Owner), GID: id(p.Group), Mode: mode(p.Mode)}
	default:
		return nil
	}
}

// maxImage is how much of the path of a program is written. The kernel programs
// keep less of one. The path of a program that ran before the sensor comes from
// /proc, and there it can be of 4 KiB.
const maxImage = 512

// image returns the path of a program. Of one that is too long it is the end,
// with the mark of a path whose beginning is missing.
func image(name string) text {
	if over := len(name) - maxImage; over > 0 {
		return absolute(name[over:], true)
	}
	return text(name)
}

// absolute returns a path, with a mark at the beginning when the start of it is
// missing.
func absolute(name string, truncated bool) text {
	if truncated {
		name = ".../" + name
	}
	return text(name)
}

// id, inode and mode write numbers the way the schema wants them, as text.
func id(n uint32) string           { return strconv.FormatUint(uint64(n), 10) }
func inode(f domain.FileID) string { return strconv.FormatUint(f.Ino, 10) }
func mode(bits uint32) string      { return fmt.Sprintf("%04o", bits&0o7777) }

// connection sets the fields about the connection that a rule saw. The source
// is always the end on this machine. Which of the two made the connection is
// not known: in a bind shell it was the other one.
func (doc *document) connection(a *detect.Alert) {
	if !a.Peer.IsValid() {
		return
	}
	doc.Destination = endpointOf(a.Peer)
	doc.Network = &network{Type: "ipv4"}
	if a.Peer.Addr().Unmap().Is6() {
		doc.Network.Type = "ipv6"
	}
	s, ok := socketTo(a, a.Peer)
	if !ok {
		return
	}
	doc.Source = endpointOf(s.Local)
	doc.Network.Transport = transports[s.Protocol]
}

// transports are the names of the protocols, by the number they have in IP.
var transports = map[uint16]string{6: "tcp", 17: "udp", 132: "sctp", 262: "mptcp"}

// socketTo returns the socket of the subject, or of one of its relays, that has
// the given remote end.
func socketTo(a *detect.Alert, peer netip.AddrPort) (domain.Socket, bool) {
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

// endpointOf returns one end of a connection, or nil when there is none.
func endpointOf(at netip.AddrPort) *endpoint {
	if !at.IsValid() {
		return nil
	}
	return &endpoint{IP: at.Addr().Unmap().WithZone("").String(), Port: at.Port()}
}

// own returns the fields of the sensor itself.
func (w *Writer) own(a *detect.Alert) ownFields {
	out := ownFields{
		Severity: a.Severity.String(),
		Incident: &incident{ID: a.Incident, Change: a.Change.String(), Signals: a.Signals, Times: a.Times, Root: w.entity(a.Root)},
		Reasons:  texts(a.Reasons),
		Trigger:  a.Trigger.String(),
		File:     text(a.Filename),
		Image:    text(a.ExeName),
		Cgroup:   text(a.Cgroup),

		FileTruncated:   a.FilenameTruncated,
		ArgsTruncated:   a.ArgsTruncated,
		StartedByKernel: a.Helper,
		LineageComplete: a.Complete,
	}
	for _, r := range a.Rules {
		out.Incident.Rules = append(out.Incident.Rules, string(r))
	}
	for i := range a.Process.Stdio {
		out.Stdio = append(out.Stdio, a.Process.Stdio[i].Type().String())
	}
	for i := range a.Lineage {
		out.Lineage = append(out.Lineage, w.ancestor(a.Lineage[i].Key, a.Lineage[i].Comm, a.Lineage[i].ExePath, a.Lineage[i].ExeLayer))
	}
	for i := range a.Relays {
		out.Relays = append(out.Relays, w.relay(&a.Relays[i]))
	}
	if a.Creds != nil {
		out.Credentials = credentialsOf(a.Creds)
		if a.Creds.InExec && !a.Creds.ProgramUnknown {
			out.Program = absolute(a.Creds.ProgramPath, a.Creds.ProgramPathTruncated)
		}
	}
	return out
}

// ancestor returns a process that an alert mentions.
func (w *Writer) ancestor(key domain.ProcKey, comm, exe string, layer domain.FileID) ancestor {
	out := ancestor{PID: key.PID, EntityID: w.entity(key), Name: text(comm), Executable: image(exe)}
	if !layer.IsZero() {
		out.LayerInode = inode(layer)
	}
	return out
}

// relay returns a process that stands between the subject and the network.
func (w *Writer) relay(r *detect.Relay) relay {
	out := relay{ancestor: w.ancestor(r.Key, r.Comm, r.ExePath, r.ExeLayer), Input: r.Input, Output: r.Output}
	if !r.InputVia.IsZero() {
		out.InputVia = w.entity(r.InputVia)
	}
	if !r.OutputVia.IsZero() {
		out.OutputVia = w.entity(r.OutputVia)
	}
	if r.Socket.Internet() {
		out.Source = endpointOf(r.Socket.Local)
		if r.Socket.Connected() {
			out.Destination = endpointOf(r.Socket.Remote)
		}
	}
	return out
}

// credentialsOf returns a change of credentials.
func credentialsOf(c *domain.Creds) *credentials {
	return &credentials{
		Old: credentialOf(&c.Old), New: credentialOf(&c.New), Gained: names(c.Gained()),
		DuringExec: c.InExec, Found: c.Found, WrittenOver: c.Found && c.InPlace,
	}
}

// credentialOf returns one set of credentials.
func credentialOf(c *domain.Cred) credential {
	return credential{
		UID:          ids{Real: c.UID, Effective: c.EUID, Saved: c.SUID, Filesystem: c.FSUID},
		GID:          ids{Real: c.GID, Effective: c.EGID, Saved: c.SGID, Filesystem: c.FSGID},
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
