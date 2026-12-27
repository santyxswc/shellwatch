/*
 * @file document.go
 * @brief The form of an alert in the Elastic Common Schema: which field holds what.
 * @author Santiago Caicedo
 */

package ecs

import (
	"net/netip"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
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
// printable ASCII only.
type text = alertline.Text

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
	// Orchestrator is the pod of Kubernetes that the process runs in.
	Orchestrator *orchestrator `json:"orchestrator,omitempty"`
	Shellwatch   ownFields     `json:"shellwatch"`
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
	// Name is the one that the pod gives the container.
	Name text `json:"name,omitempty"`
}

// orchestrator says which pod a process runs in. The resource is the pod.
type orchestrator struct {
	Type      string   `json:"type"`
	Namespace text     `json:"namespace,omitempty"`
	Resource  resource `json:"resource"`
}

type resource struct {
	Type string `json:"type"`
	ID   text   `json:"id"`
	Name text   `json:"name,omitempty"`
}

// ownFields are the ones that the schema has no name for.
type ownFields struct {
	Severity      string              `json:"severity,omitempty"`
	Incident      *alertline.Incident `json:"incident,omitempty"`
	Reasons       []text              `json:"reasons,omitempty"`
	Trigger       string              `json:"trigger,omitempty"`
	File          text                `json:"file,omitempty"`
	Image         text                `json:"image,omitempty"`
	FileTruncated bool                `json:"file_truncated,omitempty"`
	ArgsTruncated bool                `json:"args_truncated,omitempty"`
	Stdio         []string            `json:"stdio,omitempty"`
	Relays        []relay             `json:"relays,omitempty"`
	// RelaysLeftOut is how many relays are missing at the end of Relays because
	// the line was too long.
	RelaysLeftOut int                    `json:"relays_left_out,omitempty"`
	Credentials   *alertline.Credentials `json:"credentials,omitempty"`
	// Program is the one whose execution changed the credentials.
	Program         text       `json:"program,omitempty"`
	StartedByKernel bool       `json:"started_by_kernel,omitempty"`
	Cgroup          text       `json:"cgroup,omitempty"`
	Lineage         []ancestor `json:"lineage,omitempty"`
	LineageComplete bool       `json:"lineage_complete,omitempty"`
	// LineageLeftOut is how many ancestors are missing at the end of Lineage
	// because the line was too long.
	LineageLeftOut int               `json:"lineage_left_out,omitempty"`
	Lost           []alertline.Count `json:"lost,omitempty"`
	Metrics        *metrics          `json:"metrics,omitempty"`
	// Refused is the execution that was not let happen.
	Refused *alertline.Refused `json:"refused,omitempty"`
	// AskedBy is the program that asked for the execution of a file with no
	// name.
	AskedBy *alertline.AskedBy `json:"asked_by,omitempty"`
	// Module is the module that was put into the kernel, and BPFProgram the
	// BPF program that was loaded there.
	Module     *alertline.Module     `json:"module,omitempty"`
	BPFProgram *alertline.BPFProgram `json:"bpf_program,omitempty"`
	// Account is the change to a file of the accounts.
	Account *alertline.Account `json:"account,omitempty"`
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
	doc.Message = alertline.Message(a)
	doc.Event.Kind = "alert"
	doc.Event.Category = []string{"intrusion_detection", "process"}
	doc.Event.Type = []string{"info"}
	if a.Refused != nil {
		// The schema has a word for what was not let happen.
		doc.Event.Type = []string{"denied"}
	}
	doc.Event.Dataset = product + ".alert"
	doc.Event.Action = "incident-" + a.Change.String()
	doc.Event.Code = string(a.Rule)
	doc.Event.Severity = severities[a.Severity]
	doc.Event.Reason = text(strings.Join(a.Reasons, "; "))
	doc.Rule = &rule{ID: string(a.Rule), Name: info.Name, Description: info.Summary, Ruleset: product}
	doc.Threat = threatOf(info.Techniques)
	doc.Process = w.subject(a)
	doc.User = &user{ID: alertline.ID(a.Process.UID), Effective: &user{ID: alertline.ID(a.Process.EUID)}}
	if a.Creds != nil {
		doc.User = &user{ID: alertline.ID(a.Creds.Old.UID), Effective: &user{ID: alertline.ID(a.Creds.New.EUID)}}
	}
	doc.File = fileOf(a)
	doc.connection(a)
	if a.Container != "" {
		doc.Container = &container{ID: text(a.Container), Name: text(a.Pod.Container)}
	}
	if a.Pod.UID != "" {
		doc.Orchestrator = &orchestrator{
			Type: alertline.Kubernetes, Namespace: text(a.Pod.Namespace),
			Resource: resource{Type: alertline.PodResource, ID: text(a.Pod.UID), Name: text(a.Pod.Name)},
		}
	}
	doc.Shellwatch = w.own(a)
	return doc
}

// loss returns the document of an event that says that others were lost.
func (w *Writer) loss(ev domain.Event) *document {
	doc := w.base(ev.Time)
	doc.Message = alertline.LossMessage(ev.Loss)
	doc.Event.Kind = "event"
	// It is of no category: it is about the sensor. But whoever filters by
	// severity has to see it.
	doc.Event.Severity = severities[detect.SeverityMedium]
	doc.Event.Dataset = product + ".loss"
	doc.Event.Action = "events-lost"
	_, doc.Shellwatch.Lost = alertline.ByKind(ev.Loss.Lost)
	return doc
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

// subject returns the process that an alert is about. For a change of
// credentials its users are the new ones: the change is what the alert says
// that happened, and a search for what runs as root has to find it.
func (w *Writer) subject(a *detect.Alert) *process {
	p := &a.Process
	out := &process{
		PID:         p.Key.PID,
		EntityID:    w.origin.Entity(p.Key),
		Name:        text(p.Comm),
		Executable:  alertline.Image(alertline.Executable(a)),
		Args:        alertline.Texts(a.Args),
		ArgsCount:   len(a.Args),
		CommandLine: text(strings.Join(a.Args, " ")),
		User:        &user{ID: alertline.ID(p.EUID)},
		RealUser:    &user{ID: alertline.ID(p.UID)},
	}
	if a.ArgsTruncated {
		out.ArgsCount = 0
	}
	if a.Creds != nil {
		out.User.ID, out.RealUser.ID = alertline.ID(a.Creds.New.EUID), alertline.ID(a.Creds.New.UID)
	}
	// The start is a reading of the clock of the event, which began when the
	// machine did.
	if start := p.Key.StartNs; start != 0 && start <= a.BootNs {
		out.Start = stamp(a.Time.Add(-time.Duration(a.BootNs - start))) //nolint:gosec // less than the time the machine has been up
	}
	if !p.Parent.IsZero() {
		out.Parent = &process{PID: p.Parent.PID, EntityID: w.origin.Entity(p.Parent)}
		if len(a.Lineage) > 1 && a.Lineage[1].Key == p.Parent {
			out.Parent.Name, out.Parent.Executable = text(a.Lineage[1].Comm), alertline.Image(a.Lineage[1].ExePath)
		}
	}
	return out
}

// fileOf returns the file that an alert is about: the one with the code that
// the process is going to run, the program that gave it its privileges, the
// one that it was not let run, the one that a module was read from, or the file
// of the accounts that was changed.
func fileOf(a *detect.Alert) *file {
	switch {
	case a.Module != nil && a.Module.FromFile:
		m := a.Module
		return &file{Path: alertline.Absolute(m.Path, m.PathTruncated), Inode: alertline.Inode(m.File), UID: alertline.ID(m.Owner), GID: alertline.ID(m.Group), Mode: alertline.Mode(m.Mode)}
	case a.Account != nil:
		// A symbolic link that is being made has no file yet: the numbers
		// are zero.
		c := a.Account
		return &file{Path: alertline.AccountPath(c), Inode: alertline.Inode(c.File), UID: alertline.ID(c.Owner), GID: alertline.ID(c.Group), Mode: alertline.Mode(c.Mode)}
	case a.Code != nil:
		c := a.Code
		return &file{Path: alertline.Absolute(c.Path, c.PathTruncated), Inode: alertline.Inode(c.File), UID: alertline.ID(c.Owner), GID: alertline.ID(c.Group), Mode: alertline.Mode(c.Mode)}
	case a.Creds != nil && a.Rule == detect.UntrustedProgram:
		c := a.Creds
		p := &c.Program
		return &file{Path: alertline.Absolute(c.ProgramPath, c.ProgramPathTruncated), Inode: alertline.Inode(p.File), UID: alertline.ID(p.Owner), GID: alertline.ID(p.Group), Mode: alertline.Mode(p.Mode)}
	case a.Refused != nil:
		// The path is the one the process gave. One that is relative or cut
		// is left to shellwatch.refused.file: here it would name another file.
		r := a.Refused
		return &file{Path: alertline.RefusedPath(r), Inode: alertline.Inode(r.File), UID: alertline.ID(r.FileOwner), GID: alertline.ID(r.FileGroup), Mode: alertline.Mode(r.FileMode)}
	default:
		return nil
	}
}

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
	s, ok := alertline.SocketTo(a, a.Peer)
	if !ok {
		return
	}
	doc.Source = endpointOf(s.Local)
	doc.Network.Transport = alertline.Transports[s.Protocol]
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
		Incident: w.origin.IncidentOf(a),
		Reasons:  alertline.Texts(a.Reasons),
		Trigger:  a.Trigger.String(),
		Stdio:    alertline.Stdio(a),
		File:     text(a.Filename),
		Image:    text(a.ExeName),
		Cgroup:   text(a.Cgroup),

		FileTruncated:   a.FilenameTruncated,
		ArgsTruncated:   a.ArgsTruncated,
		StartedByKernel: a.Helper,
		LineageComplete: a.Complete,
	}
	for i := range a.Lineage {
		out.Lineage = append(out.Lineage, w.ancestor(a.Lineage[i].Key, a.Lineage[i].Comm, a.Lineage[i].ExePath, a.Lineage[i].ExeLayer))
	}
	for i := range a.Relays {
		out.Relays = append(out.Relays, w.relay(&a.Relays[i]))
	}
	out.Refused = alertline.RefusedOf(a)
	out.AskedBy = alertline.AskedByOf(a)
	out.Module, out.BPFProgram = alertline.ModuleOf(a), alertline.BPFProgramOf(a)
	out.Account = alertline.AccountOf(a)
	if a.Creds != nil {
		out.Credentials = alertline.CredentialsOf(a.Creds)
		if a.Creds.InExec && !a.Creds.ProgramUnknown {
			out.Program = alertline.Absolute(a.Creds.ProgramPath, a.Creds.ProgramPathTruncated)
		}
	}
	return out
}

// ancestor returns a process that an alert mentions.
func (w *Writer) ancestor(key domain.ProcKey, comm, exe string, layer domain.FileID) ancestor {
	out := ancestor{PID: key.PID, EntityID: w.origin.Entity(key), Name: text(comm), Executable: alertline.Image(exe)}
	if !layer.IsZero() {
		out.LayerInode = alertline.Inode(layer)
	}
	return out
}

// relay returns a process that stands between the subject and the network.
func (w *Writer) relay(r *detect.Relay) relay {
	out := relay{ancestor: w.ancestor(r.Key, r.Comm, r.ExePath, r.ExeLayer), Input: r.Input, Output: r.Output}
	if !r.InputVia.IsZero() {
		out.InputVia = w.origin.Entity(r.InputVia)
	}
	if !r.OutputVia.IsZero() {
		out.OutputVia = w.origin.Entity(r.OutputVia)
	}
	if r.Socket.Internet() {
		out.Source = endpointOf(r.Socket.Local)
		if r.Socket.Connected() {
			out.Destination = endpointOf(r.Socket.Remote)
		}
	}
	return out
}
