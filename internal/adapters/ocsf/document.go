/*
 * @file document.go
 * @brief The form of an alert as a Detection Finding of OCSF, and of a loss as an Application Error: which attribute holds what.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/alertline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// product is the name of the sensor in the attributes that ask who says so.
const product = "shellwatch"

// The numbers that the schema gives to the two classes that are written, and
// to what happens in them.
const (
	categoryFindings    = 2
	classFinding        = 2004
	activityCreate      = 1
	activityUpdate      = 2
	categoryApplication = 6
	classError          = 6008
	activityError       = 1
)

// Numbers of the schema for attributes that have one value here.
const (
	// statusNew is a finding that nobody has looked at. The sensor does not
	// know when somebody does.
	statusNew = 1
	// analyticRule is a detection that is a rule.
	analyticRule = 1
	// fileRegular is a file that is not a directory, a device or a link. The
	// schema asks for it when it is not known whether the file is a program.
	fileRegular = 1
	// deviceUnknown is a machine of which the sensor does not know the kind.
	deviceUnknown = 0
	// directionUnknown is a connection of which it is not known who made it.
	directionUnknown = 0
	// actionDenied and dispositionBlocked are what the sensor did with an
	// execution that it refused: it did not let it happen.
	actionDenied       = 2
	dispositionBlocked = 2
)

// The profiles of the schema that a document uses: the machine and who acted
// on it, and the times as text next to the numbers. The one for security
// controls is used only by a finding about an execution that was refused: it
// is the only time that the sensor does something with what it sees.
const (
	profileHost     = "host"
	profileDatetime = "datetime"
	profileControl  = "security_control"
)

// text is a string that can come from the watched system. It is written in
// printable ASCII only.
type text = alertline.Text

// document is one line: a Detection Finding, or an Application Error for a
// loss. The names of all the attributes but those under the last one are those
// of the schema. The action and the disposition say what the sensor did with
// what it saw, and are written only when it refused an execution.
type document struct {
	ActivityID    int          `json:"activity_id"`
	ActivityName  string       `json:"activity_name"`
	CategoryUID   int          `json:"category_uid"`
	CategoryName  string       `json:"category_name"`
	ClassUID      int          `json:"class_uid"`
	ClassName     string       `json:"class_name"`
	TypeUID       int          `json:"type_uid"`
	TypeName      string       `json:"type_name"`
	Time          int64        `json:"time"`
	TimeDT        string       `json:"time_dt"`
	SeverityID    int          `json:"severity_id"`
	Severity      string       `json:"severity"`
	StatusID      int          `json:"status_id,omitempty"`
	Status        string       `json:"status,omitempty"`
	IsAlert       bool         `json:"is_alert,omitempty"`
	ActionID      int          `json:"action_id,omitempty"`
	Action        string       `json:"action,omitempty"`
	DispositionID int          `json:"disposition_id,omitempty"`
	Disposition   string       `json:"disposition,omitempty"`
	Message       text         `json:"message"`
	Metadata      metadata     `json:"metadata"`
	FindingInfo   *findingInfo `json:"finding_info,omitempty"`
	Device        *device      `json:"device,omitempty"`
	Actor         *actor       `json:"actor,omitempty"`
	Evidences     []evidence   `json:"evidences,omitempty"`
	Unmapped      unmapped     `json:"unmapped"`
}

type metadata struct {
	Version  string      `json:"version"`
	Product  productInfo `json:"product"`
	Profiles []string    `json:"profiles"`
	UID      string      `json:"uid,omitempty"`
	Sequence uint64      `json:"sequence"`
	// IsTruncated says that part of the document was left out so that the line
	// stays short.
	IsTruncated bool `json:"is_truncated,omitempty"`
}

type productInfo struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version,omitempty"`
}

// findingInfo says what was found and by which rule. Its id is that of the
// incident, so that the alerts of one incident are one finding.
type findingInfo struct {
	UID          string   `json:"uid"`
	Title        text     `json:"title"`
	Desc         text     `json:"desc"`
	CreatedTime  int64    `json:"created_time,omitempty"`
	ModifiedTime int64    `json:"modified_time,omitempty"`
	Analytic     analytic `json:"analytic"`
	Attacks      []attack `json:"attacks,omitempty"`
}

type analytic struct {
	TypeID int    `json:"type_id"`
	Type   string `json:"type"`
	UID    string `json:"uid"`
	Name   string `json:"name,omitempty"`
	Desc   string `json:"desc,omitempty"`
}

type device struct {
	Hostname text   `json:"hostname"`
	BootUID  text   `json:"boot_uid,omitempty"`
	TypeID   int    `json:"type_id"`
	Type     string `json:"type"`
}

// actor is who did what the alert is about: the process, and the user that it
// was.
type actor struct {
	Process *process `json:"process"`
	User    *user    `json:"user"`
}

type user struct {
	UID string `json:"uid"`
}

// evidence is something that the rule saw. The first one is the subject of the
// alert, with its connection, its container and the file that the alert is
// about. Each of the others is a relay with its connection.
type evidence struct {
	Name           string      `json:"name"`
	Process        *process    `json:"process"`
	File           *file       `json:"file,omitempty"`
	SrcEndpoint    *endpoint   `json:"src_endpoint,omitempty"`
	DstEndpoint    *endpoint   `json:"dst_endpoint,omitempty"`
	ConnectionInfo *connection `json:"connection_info,omitempty"`
	Container      *container  `json:"container,omitempty"`
}

// The names of the two kinds of evidence.
const (
	evidenceSubject = "subject"
	evidenceRelay   = "relay"
)

type process struct {
	PID  uint32 `json:"pid"`
	UID  string `json:"uid"`
	Name text   `json:"name,omitempty"`
	// CmdLine is nil for a process whose arguments the alert does not have, and
	// empty for the subject when they are not known: the schema asks for that.
	CmdLine       *text  `json:"cmd_line,omitempty"`
	CreatedTime   int64  `json:"created_time,omitempty"`
	CreatedTimeDT string `json:"created_time_dt,omitempty"`
	// File is the program of the subject, and Path that of any other process.
	// A file has to have its name next to its path, and a long path twice in
	// every process of an alert leaves room for fewer of them.
	File          *file    `json:"file,omitempty"`
	Path          text     `json:"path,omitempty"`
	User          *user    `json:"user,omitempty"`
	ParentProcess *process `json:"parent_process,omitempty"`
	// Ancestry is the processes that it descends from, the nearest first.
	Ancestry []entity `json:"ancestry,omitempty"`
}

// entity is a process that the subject descends from.
type entity struct {
	PID  uint32 `json:"pid"`
	UID  string `json:"uid"`
	Name text   `json:"name,omitempty"`
	Path text   `json:"path,omitempty"`
}

type file struct {
	// Name is the last part of the path. It is empty when the path is not
	// known: the schema does not allow a file without it.
	Name   text   `json:"name"`
	Path   text   `json:"path,omitempty"`
	TypeID int    `json:"type_id"`
	UID    string `json:"uid,omitempty"`
	Owner  *user  `json:"owner,omitempty"`
}

type endpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

type connection struct {
	DirectionID   int    `json:"direction_id"`
	ProtocolVerID int    `json:"protocol_ver_id,omitempty"`
	ProtocolNum   uint16 `json:"protocol_num,omitempty"`
	ProtocolName  string `json:"protocol_name,omitempty"`
}

// container is where the process runs. In a pod of Kubernetes it also has the
// name that the pod gives the container and the uid of the pod. The schema
// asks for the id or the name of the container, so a process of a pod that is
// in no container has no container here: its pod is under unmapped.
type container struct {
	UID          text   `json:"uid"`
	Name         text   `json:"name,omitempty"`
	Orchestrator string `json:"orchestrator,omitempty"`
	PodUUID      text   `json:"pod_uuid,omitempty"`
}

// orchestrator has what the container of the schema has no attribute for: the
// namespace and the name of the pod, under the names of the other format. It
// has the uid of the pod too when there is no container to say it.
type orchestrator struct {
	Namespace text     `json:"namespace,omitempty"`
	Resource  resource `json:"resource"`
}

type resource struct {
	ID   text `json:"id,omitempty"`
	Name text `json:"name,omitempty"`
}

// unmapped are the fields that the schema has no attribute for. Their names
// are those that the same fields have under "shellwatch" in the alerts with
// the names of the Elastic Common Schema. The last four have a name of that
// schema there, and none in this one.
type unmapped struct {
	Incident      *alertline.Incident `json:"incident,omitempty"`
	Reasons       []text              `json:"reasons,omitempty"`
	Trigger       string              `json:"trigger,omitempty"`
	File          text                `json:"file,omitempty"`
	Image         text                `json:"image,omitempty"`
	FileTruncated bool                `json:"file_truncated,omitempty"`
	ArgsTruncated bool                `json:"args_truncated,omitempty"`
	Stdio         []string            `json:"stdio,omitempty"`
	// Relays says of each relay what the schema has no place for. The process
	// and its connection are in the evidence with the same id.
	Relays        []relay `json:"relays,omitempty"`
	RelaysLeftOut int     `json:"relays_left_out,omitempty"`
	// Credentials are the ones before and after a change, and Program the one
	// whose execution changed them.
	Credentials     *alertline.Credentials `json:"credentials,omitempty"`
	Program         text                   `json:"program,omitempty"`
	StartedByKernel bool                   `json:"started_by_kernel,omitempty"`
	Cgroup          text                   `json:"cgroup,omitempty"`
	// Lineage has the processes of the lineage whose program is on an overlay,
	// with the inode of the file in the layer. The rest of what is known of
	// them is in the ancestry of the process.
	Lineage         []layer           `json:"lineage,omitempty"`
	LineageComplete bool              `json:"lineage_complete,omitempty"`
	LineageLeftOut  int               `json:"lineage_left_out,omitempty"`
	Lost            []alertline.Count `json:"lost,omitempty"`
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
	// Args are the arguments one by one, which the command line does not tell
	// apart when one has a space in it.
	Args []text `json:"args,omitempty"`
	// FileGID and FileMode are the group and the permissions of the file that
	// the alert is about.
	FileGID  string `json:"file_gid,omitempty"`
	FileMode string `json:"file_mode,omitempty"`
	// Orchestrator has the namespace and the name of the pod of Kubernetes
	// that the process runs in.
	Orchestrator *orchestrator `json:"orchestrator,omitempty"`
}

// layer names the file of the layer of a container image that the program of
// a process comes from. It is what an exception for it names.
type layer struct {
	EntityID   string `json:"entity_id"`
	LayerInode string `json:"layer_inode"`
}

type relay struct {
	EntityID   string `json:"entity_id"`
	LayerInode string `json:"layer_inode,omitempty"`
	Input      bool   `json:"input"`
	Output     bool   `json:"output"`
	InputVia   string `json:"input_via_entity_id,omitempty"`
	OutputVia  string `json:"output_via_entity_id,omitempty"`
}

// severities are the numbers and the names that the schema has for the four
// levels of the sensor.
var severities = map[detect.Severity]struct {
	id   int
	name string
}{
	detect.SeverityLow:      {id: 2, name: "Low"},
	detect.SeverityMedium:   {id: 3, name: "Medium"},
	detect.SeverityHigh:     {id: 4, name: "High"},
	detect.SeverityCritical: {id: 5, name: "Critical"},
}

// base returns a document with what all of them have.
func (w *Writer) base(at time.Time, severity detect.Severity) *document {
	doc := &document{
		Time:       at.UnixMilli(),
		TimeDT:     stamp(at),
		SeverityID: severities[severity].id,
		Severity:   severities[severity].name,
		Metadata: metadata{
			Version:  SchemaVersion,
			Product:  productInfo{Name: product, VendorName: product, Version: w.origin.Version},
			Profiles: []string{profileDatetime},
		},
	}
	if doc.Severity == "" {
		doc.Severity = "Unknown"
	}
	// The schema does not allow a device without a name. The id of the boot
	// alone is in the id of every process.
	if w.origin.Hostname != "" {
		doc.Device = &device{Hostname: text(w.origin.Hostname), BootUID: text(w.origin.BootID), TypeID: deviceUnknown, Type: "Unknown"}
		doc.Metadata.Profiles = []string{profileHost, profileDatetime}
	}
	return doc
}

// stamp writes an instant as text, with all that is known of it. The number of
// the schema is in milliseconds.
func stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// finding returns the document of an alert. An incident is one finding: the
// alert that opens it creates the finding, and the others update it.
func (w *Writer) finding(a *detect.Alert) *document {
	info := a.Rule.Info()
	doc := w.base(a.Time, a.Severity)
	doc.CategoryUID, doc.CategoryName = categoryFindings, "Findings"
	doc.ClassUID, doc.ClassName = classFinding, "Detection Finding"
	doc.ActivityID, doc.ActivityName = activityUpdate, "Update"
	if a.Change == detect.Opened {
		doc.ActivityID, doc.ActivityName = activityCreate, "Create"
	}
	doc.TypeUID, doc.TypeName = classFinding*100+doc.ActivityID, "Detection Finding: "+doc.ActivityName
	doc.StatusID, doc.Status = statusNew, "New"
	doc.IsAlert = true
	doc.Message = alertline.Message(a)
	doc.Metadata.Profiles = []string{profileHost, profileDatetime}
	if a.Refused != nil {
		doc.ActionID, doc.Action = actionDenied, "Denied"
		doc.DispositionID, doc.Disposition = dispositionBlocked, "Blocked"
		doc.Metadata.Profiles = append(doc.Metadata.Profiles, profileControl)
	}

	doc.FindingInfo = &findingInfo{
		UID:      w.findingID(a.Incident),
		Title:    text(fmt.Sprintf("%s: %s (pid %d)", alertline.RuleName(a.Rule), a.Process.Comm, a.Process.Key.PID)),
		Desc:     text(strings.Join(a.Reasons, "; ")),
		Analytic: analytic{TypeID: analyticRule, Type: "Rule", UID: string(a.Rule), Name: info.Name, Desc: info.Summary},
		Attacks:  attacksOf(info.Techniques),
	}
	if a.Change == detect.Opened {
		doc.FindingInfo.CreatedTime = doc.Time
	} else {
		doc.FindingInfo.ModifiedTime = doc.Time
	}

	// Who it was: in a change of credentials, the user from before it.
	was := a.Process.UID
	if a.Creds != nil {
		was = a.Creds.Old.UID
	}
	p := &a.Process
	doc.Actor = &actor{
		Process: &process{PID: p.Key.PID, UID: w.origin.Entity(p.Key), Name: text(p.Comm)},
		User:    &user{UID: alertline.ID(was)},
	}

	subject := evidence{Name: evidenceSubject, Process: w.subject(a), File: fileOf(a)}
	subject.connection(a)
	if a.Container != "" {
		subject.Container = &container{UID: text(a.Container), Name: text(a.Pod.Container)}
		if a.Pod.UID != "" {
			subject.Container.Orchestrator, subject.Container.PodUUID = alertline.Kubernetes, text(a.Pod.UID)
		}
	}
	doc.Evidences = []evidence{subject}
	for i := range a.Relays {
		doc.Evidences = append(doc.Evidences, w.relay(&a.Relays[i]))
	}
	doc.Unmapped = w.unmapped(a)
	return doc
}

// findingID returns the id of the finding of an incident. The incidents of a
// run are numbered, so the id of the run makes it different from those of
// other runs. A replay has none, and its ids are unique only within the
// recording.
func (w *Writer) findingID(incident uint64) string {
	id := fmt.Sprintf("incident-%d", incident)
	if w.origin.Run != "" {
		id = w.origin.Run + "-" + id
	}
	return id
}

// loss returns the document of an event that says that others were lost. It is
// an error of the sensor itself, and whoever filters by severity has to see
// it.
func (w *Writer) loss(ev domain.Event) *document {
	doc := w.base(ev.Time, detect.SeverityMedium)
	doc.CategoryUID, doc.CategoryName = categoryApplication, "Application Activity"
	doc.ClassUID, doc.ClassName = classError, "Application Error"
	doc.ActivityID, doc.ActivityName = activityError, "General Error"
	doc.TypeUID, doc.TypeName = classError*100+activityError, "Application Error: General Error"
	doc.Message = alertline.LossMessage(ev.Loss)
	_, doc.Unmapped.Lost = alertline.ByKind(ev.Loss.Lost)
	return doc
}

// subject returns the process that an alert is about. For a change of
// credentials its user is the new one: the change is what the alert says that
// happened, and a search for what runs as root has to find it.
func (w *Writer) subject(a *detect.Alert) *process {
	p := &a.Process
	line := text(strings.Join(a.Args, " "))
	out := &process{
		PID:     p.Key.PID,
		UID:     w.origin.Entity(p.Key),
		Name:    text(p.Comm),
		CmdLine: &line,
		File:    programOf(alertline.Image(alertline.Executable(a))),
		User:    &user{UID: alertline.ID(p.EUID)},
	}
	if a.Creds != nil {
		out.User.UID = alertline.ID(a.Creds.New.EUID)
	}
	// The start is a reading of the clock of the event, which began when the
	// machine did.
	if start := p.Key.StartNs; start != 0 && start <= a.BootNs {
		started := a.Time.Add(-time.Duration(a.BootNs - start)) //nolint:gosec // less than the time the machine has been up
		out.CreatedTime, out.CreatedTimeDT = started.UnixMilli(), stamp(started)
	}
	if !p.Parent.IsZero() {
		out.ParentProcess = &process{PID: p.Parent.PID, UID: w.origin.Entity(p.Parent)}
		if len(a.Lineage) > 1 && a.Lineage[1].Key == p.Parent {
			out.ParentProcess.Name, out.ParentProcess.Path = text(a.Lineage[1].Comm), alertline.Image(a.Lineage[1].ExePath)
		}
	}
	// The first one of the lineage is the subject itself.
	for i := 1; i < len(a.Lineage); i++ {
		l := &a.Lineage[i]
		out.Ancestry = append(out.Ancestry, entity{PID: l.Key.PID, UID: w.origin.Entity(l.Key), Name: text(l.Comm), Path: alertline.Image(l.ExePath)})
	}
	return out
}

// programOf returns the file of a program by its path, or nil when the path is
// not known.
func programOf(name text) *file {
	if name == "" {
		return nil
	}
	return &file{Name: text(path.Base(string(name))), Path: name, TypeID: fileRegular}
}

// fileOf returns the file that an alert is about: the one with the code that
// the process is going to run, the program that gave it its privileges, the
// one that it was not let run, the one that a module was read from, or the file
// of the accounts that was changed.
func fileOf(a *detect.Alert) *file {
	switch {
	case a.Module != nil && a.Module.FromFile:
		m := a.Module
		return described(alertline.Absolute(m.Path, m.PathTruncated), m.File, m.Owner)
	case a.Account != nil:
		c := a.Account
		return described(alertline.AccountPath(c), c.File, c.Owner)
	case a.Code != nil:
		c := a.Code
		return described(alertline.Absolute(c.Path, c.PathTruncated), c.File, c.Owner)
	case a.Creds != nil && a.Rule == detect.UntrustedProgram:
		c := a.Creds
		return described(alertline.Absolute(c.ProgramPath, c.ProgramPathTruncated), c.Program.File, c.Program.Owner)
	case a.Refused != nil:
		// The path is the one the process gave. One that is relative or cut
		// is left to unmapped.refused.file: here it would name another file.
		r := a.Refused
		return described(alertline.RefusedPath(r), r.File, r.FileOwner)
	default:
		return nil
	}
}

// described returns a file of which the kernel said the number and the owner.
func described(name text, id domain.FileID, owner uint32) *file {
	out := &file{Path: name, TypeID: fileRegular, UID: alertline.Inode(id), Owner: &user{UID: alertline.ID(owner)}}
	if name != "" {
		out.Name = text(path.Base(string(name)))
	}
	return out
}

// groupAndMode returns the group and the permissions of the file that an alert
// is about, which the file of the schema has no attribute for.
func groupAndMode(a *detect.Alert) (gid, mode string) {
	switch {
	case a.Module != nil && a.Module.FromFile:
		return alertline.ID(a.Module.Group), alertline.Mode(a.Module.Mode)
	case a.Account != nil:
		return alertline.ID(a.Account.Group), alertline.Mode(a.Account.Mode)
	case a.Code != nil:
		return alertline.ID(a.Code.Group), alertline.Mode(a.Code.Mode)
	case a.Creds != nil && a.Rule == detect.UntrustedProgram:
		return alertline.ID(a.Creds.Program.Group), alertline.Mode(a.Creds.Program.Mode)
	case a.Refused != nil:
		return alertline.ID(a.Refused.FileGroup), alertline.Mode(a.Refused.FileMode)
	default:
		return "", ""
	}
}

// connection sets the attributes about the connection that a rule saw. The
// source is always the end on this machine. Which of the two made the
// connection is not known: in a bind shell it was the other one.
func (e *evidence) connection(a *detect.Alert) {
	if !a.Peer.IsValid() {
		return
	}
	e.DstEndpoint = endpointOf(a.Peer)
	e.ConnectionInfo = connectionOf(a.Peer.Addr(), 0)
	s, ok := alertline.SocketTo(a, a.Peer)
	if !ok {
		return
	}
	e.SrcEndpoint = endpointOf(s.Local)
	e.ConnectionInfo = connectionOf(a.Peer.Addr(), s.Protocol)
}

// connectionOf says which version of IP an address is of, and the protocol
// over it, when it is known. The number is written for the protocols that have
// one in IP. The one of Multipath TCP is of Linux only, so it has the name
// alone.
func connectionOf(addr netip.Addr, protocol uint16) *connection {
	out := &connection{DirectionID: directionUnknown, ProtocolVerID: 4, ProtocolName: alertline.Transports[protocol]}
	if addr.Unmap().Is6() {
		out.ProtocolVerID = 6
	}
	if protocol < 256 {
		out.ProtocolNum = protocol
	}
	return out
}

// endpointOf returns one end of a connection, or nil when there is none.
func endpointOf(at netip.AddrPort) *endpoint {
	if !at.IsValid() {
		return nil
	}
	return &endpoint{IP: alertline.Address(at), Port: at.Port()}
}

// relay returns the evidence of a process that stands between the subject and
// the network: the process, and the connection that it holds.
func (w *Writer) relay(r *detect.Relay) evidence {
	out := evidence{Name: evidenceRelay, Process: &process{
		PID: r.Key.PID, UID: w.origin.Entity(r.Key), Name: text(r.Comm), Path: alertline.Image(r.ExePath),
	}}
	if r.Socket.Internet() {
		out.SrcEndpoint = endpointOf(r.Socket.Local)
		out.ConnectionInfo = connectionOf(r.Socket.Local.Addr(), r.Socket.Protocol)
		if r.Socket.Connected() {
			out.DstEndpoint = endpointOf(r.Socket.Remote)
		}
	}
	return out
}

// orchestratorOf returns what is said about the pod of the subject outside
// its container, or nil when there is nothing: the names of the pod, and its
// uid when the subject is in no container that would say it.
func orchestratorOf(a *detect.Alert) *orchestrator {
	out := orchestrator{Namespace: text(a.Pod.Namespace), Resource: resource{Name: text(a.Pod.Name)}}
	if a.Container == "" {
		out.Resource.ID = text(a.Pod.UID)
	}
	if out == (orchestrator{}) {
		return nil
	}
	return &out
}

// unmapped returns what the schema has no attribute for.
func (w *Writer) unmapped(a *detect.Alert) unmapped {
	out := unmapped{
		Incident: w.origin.IncidentOf(a),
		Reasons:  alertline.Texts(a.Reasons),
		Trigger:  a.Trigger.String(),
		File:     text(a.Filename),
		Image:    text(a.ExeName),
		Stdio:    alertline.Stdio(a),
		Cgroup:   text(a.Cgroup),
		Args:     alertline.Texts(a.Args),

		FileTruncated:   a.FilenameTruncated,
		ArgsTruncated:   a.ArgsTruncated,
		StartedByKernel: a.Helper,
		LineageComplete: a.Complete,
	}
	out.FileGID, out.FileMode = groupAndMode(a)
	out.Refused = alertline.RefusedOf(a)
	out.AskedBy = alertline.AskedByOf(a)
	out.Module, out.BPFProgram = alertline.ModuleOf(a), alertline.BPFProgramOf(a)
	out.Account = alertline.AccountOf(a)
	out.Orchestrator = orchestratorOf(a)
	for i := range a.Lineage {
		if l := &a.Lineage[i]; !l.ExeLayer.IsZero() {
			out.Lineage = append(out.Lineage, layer{EntityID: w.origin.Entity(l.Key), LayerInode: alertline.Inode(l.ExeLayer)})
		}
	}
	for i := range a.Relays {
		r := &a.Relays[i]
		extra := relay{EntityID: w.origin.Entity(r.Key), Input: r.Input, Output: r.Output}
		if !r.ExeLayer.IsZero() {
			extra.LayerInode = alertline.Inode(r.ExeLayer)
		}
		if !r.InputVia.IsZero() {
			extra.InputVia = w.origin.Entity(r.InputVia)
		}
		if !r.OutputVia.IsZero() {
			extra.OutputVia = w.origin.Entity(r.OutputVia)
		}
		out.Relays = append(out.Relays, extra)
	}
	if a.Creds != nil {
		out.Credentials = alertline.CredentialsOf(a.Creds)
		if a.Creds.InExec && !a.Creds.ProgramUnknown {
			out.Program = alertline.Absolute(a.Creds.ProgramPath, a.Creds.ProgramPathTruncated)
		}
	}
	return out
}

// Ancestors says how many processes of the lineage are written, the subject
// among them. A loss has none.
func (doc *document) Ancestors() int {
	if len(doc.Evidences) == 0 {
		return 0
	}
	return len(doc.Evidences[0].Process.Ancestry) + 1
}

// Relays says how many relays are written.
func (doc *document) Relays() int {
	return len(doc.Unmapped.Relays)
}

// DropAncestor leaves out the farthest ancestor, and counts it. The file of
// its layer goes with it.
func (doc *document) DropAncestor() []any {
	p := doc.Evidences[0].Process
	last := p.Ancestry[len(p.Ancestry)-1]
	p.Ancestry = p.Ancestry[:len(p.Ancestry)-1]
	doc.Unmapped.LineageLeftOut++
	doc.Metadata.IsTruncated = true
	gone := []any{last}
	if layers := doc.Unmapped.Lineage; len(layers) > 0 && layers[len(layers)-1].EntityID == last.UID {
		gone = append(gone, layers[len(layers)-1])
		doc.Unmapped.Lineage = layers[:len(layers)-1]
	}
	return gone
}

// DropRelay leaves out the last relay, and counts it. Its evidence is the last
// one: the relays come after the subject, in the same order.
func (doc *document) DropRelay() []any {
	relays, evidences := doc.Unmapped.Relays, doc.Evidences
	gone := []any{relays[len(relays)-1], evidences[len(evidences)-1]}
	doc.Unmapped.Relays, doc.Evidences = relays[:len(relays)-1], evidences[:len(evidences)-1]
	doc.Unmapped.RelaysLeftOut++
	doc.Metadata.IsTruncated = true
	return gone
}
