/*
 * @file format.go
 * @brief The recording format: one JSON object per line, versioned, with a lossless encoding for the byte
 *        strings that come from the kernel.
 * @author Santiago Caicedo
 */

// Package eventlog reads and writes recordings of kernel events as JSON Lines.
// A recording replays through the same engine as live events, which is what
// lets the detection logic be tested without a kernel or root.
package eventlog

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/adapters/asciijson"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Version is the format version written to every line. A reader refuses lines
// of a version it does not know instead of guessing. The format may still
// change between releases before 1.0, and the number changes with it.
const Version = 7

// record is one line of a recording. Exactly one payload is present: the one
// named by Kind.
type record struct {
	V          int               `json:"v"`
	Kind       string            `json:"kind"`
	BootNs     uint64            `json:"boot_ns"`
	Time       time.Time         `json:"time"`
	Exec       *execRec          `json:"exec,omitempty"`
	Fork       *processRec       `json:"fork,omitempty"`
	Exit       *exitRec          `json:"exit,omitempty"`
	Snapshot   *snapshotRec      `json:"snapshot,omitempty"`
	Cgroup     *cgroupRec        `json:"cgroup,omitempty"`
	CgroupGone *cgroupGoneRec    `json:"cgroup_gone,omitempty"`
	Loss       map[string]uint64 `json:"loss,omitempty"`
	Holdings   *holdingsRec      `json:"holdings,omitempty"`
	Creds      *credsRec         `json:"creds,omitempty"`
	Code       *codeRec          `json:"code,omitempty"`
	Helpers    *helpersRec       `json:"helpers,omitempty"`
	Refused    *refusedRec       `json:"refused,omitempty"`
	Pod        *podRec           `json:"pod,omitempty"`
	Module     *moduleRec        `json:"module,omitempty"`
	BPF        *bpfRec           `json:"bpf,omitempty"`
	Account    *accountRec       `json:"account,omitempty"`
}

// procRec is the recorded form of domain.ProcKey.
type procRec struct {
	PID     uint32 `json:"pid"`
	StartNs uint64 `json:"start_ns"`
}

// exeRec is the recorded form of the file a process runs: its identity, the
// user that owns it and its mode bits.
type exeRec struct {
	Dev   uint32 `json:"dev"`
	Ino   uint64 `json:"ino"`
	Owner uint32 `json:"owner"`
	Mode  uint32 `json:"mode"`
}

// layerRec is the recorded form of the file that an overlay shows.
type layerRec struct {
	Dev uint32 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// fromLayer converts the file that an overlay shows: nil when there is none.
func fromLayer(f domain.FileID) *layerRec {
	if f.IsZero() {
		return nil
	}
	return &layerRec{Dev: f.Dev, Ino: f.Ino}
}

// toLayer is the inverse of fromLayer.
func (l *layerRec) toLayer() domain.FileID {
	if l == nil {
		return domain.FileID{}
	}
	return domain.FileID{Dev: l.Dev, Ino: l.Ino}
}

// processRec is the recorded form of domain.Process.
type processRec struct {
	Proc   procRec `json:"proc"`
	Parent procRec `json:"parent"`
	UID    uint32  `json:"uid"`
	EUID   uint32  `json:"euid"`
	Comm   text    `json:"comm"`
	Exe    exeRec  `json:"exe"`
	// Layer is left out for a file that is not on an overlay.
	Layer        *layerRec `json:"exe_layer,omitempty"`
	ExeSize      uint64    `json:"exe_size,omitempty"`
	KernelThread bool      `json:"kernel_thread,omitempty"`
	CgroupID     uint64    `json:"cgroup_id"`
	MntNS        uint32    `json:"mnt_ns"`
	PidNS        uint32    `json:"pid_ns"`
	// Stdio holds descriptors 0, 1 and 2; a closed one is null.
	Stdio [domain.StdioFDs]*fdRec `json:"stdio"`
}

// fdRec is the recorded form of domain.Descriptor.
type fdRec struct {
	Dev   uint32   `json:"dev"`
	Ino   uint64   `json:"ino"`
	Mode  uint32   `json:"mode"`
	Rdev  uint32   `json:"rdev,omitempty"`
	FS    uint32   `json:"fs"`
	Flags uint32   `json:"flags"`
	Sock  *sockRec `json:"sock,omitempty"`
}

// sockRec is the recorded form of domain.Socket. The two ends are written as
// address and port, and only for the internet families.
type sockRec struct {
	Family   uint16 `json:"family"`
	Type     uint16 `json:"type"`
	Protocol uint16 `json:"protocol,omitempty"`
	State    uint8  `json:"state"`
	Local    string `json:"local,omitempty"`
	Remote   string `json:"remote,omitempty"`
}

// fileRec is the recorded form of domain.FileID.
type fileRec struct {
	Dev uint32 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// heldRec is the recorded form of domain.Holding.
type heldRec struct {
	Proc procRec  `json:"proc"`
	FD   uint32   `json:"fd"`
	File *fdRec   `json:"file"`
	Peer *fileRec `json:"peer,omitempty"`
}

// holdingsRec is the recorded form of domain.Holdings. The answer to a
// question that named nothing is an empty object.
type holdingsRec struct {
	Files     []fileRec `json:"files,omitempty"`
	Procs     []procRec `json:"procs,omitempty"`
	Held      []heldRec `json:"held,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
}

// execRec is the recorded form of domain.Exec.
type execRec struct {
	processRec
	Filename          text   `json:"filename"`
	FilenameTruncated bool   `json:"filename_truncated,omitempty"`
	ExeName           text   `json:"exe_name,omitempty"`
	Args              []text `json:"args,omitempty"`
	ArgsTruncated     bool   `json:"args_truncated,omitempty"`
	Helper            bool   `json:"helper,omitempty"`
	// Nameless and Anonymous are about the file of the image: no name leads
	// to it, and it never was in a directory.
	Nameless  bool   `json:"nameless,omitempty"`
	Anonymous bool   `json:"anonymous,omitempty"`
	ExeFS     uint32 `json:"exe_fs,omitempty"`
	// Dir is left out when the directory of that file is not known.
	Dir *imageDirRec `json:"exe_dir,omitempty"`
}

// imageDirRec is the recorded form of the directory that the file of an image is
// in: the user that owns it and its mode bits.
type imageDirRec struct {
	Owner uint32 `json:"owner"`
	Mode  uint32 `json:"mode"`
}

// fromImageDir converts the directory of an image: nil when it is not known.
func fromImageDir(owner, mode uint32) *imageDirRec {
	if mode == 0 {
		return nil
	}
	return &imageDirRec{Owner: owner, Mode: mode}
}

// toImageDir is the inverse of fromImageDir.
func (d *imageDirRec) toImageDir() (owner, mode uint32) {
	if d == nil {
		return 0, 0
	}
	return d.Owner, d.Mode
}

// refusedRec is the recorded form of domain.Refused. The process is the one
// that asked, and File is what it was not let run.
type refusedRec struct {
	processRec
	File              codeFileRec `json:"file"`
	FileLayer         *layerRec   `json:"file_layer,omitempty"`
	FileSize          uint64      `json:"file_size,omitempty"`
	Filename          text        `json:"filename"`
	FilenameTruncated bool        `json:"filename_truncated,omitempty"`
	Name              text        `json:"name,omitempty"`
	Asker             text        `json:"asker,omitempty"`
	ByFile            bool        `json:"by_file,omitempty"`
	ByAsker           bool        `json:"by_asker,omitempty"`
}

// credRec is the recorded form of domain.Cred.
type credRec struct {
	UID         uint32 `json:"uid"`
	EUID        uint32 `json:"euid"`
	SUID        uint32 `json:"suid"`
	FSUID       uint32 `json:"fsuid"`
	GID         uint32 `json:"gid"`
	EGID        uint32 `json:"egid"`
	SGID        uint32 `json:"sgid"`
	FSGID       uint32 `json:"fsgid"`
	Effective   uint64 `json:"cap_effective"`
	Permitted   uint64 `json:"cap_permitted"`
	Inheritable uint64 `json:"cap_inheritable"`
	Bounding    uint64 `json:"cap_bounding"`
	Ambient     uint64 `json:"cap_ambient"`
	UserNS      uint32 `json:"userns"`
	UserNSLevel uint32 `json:"userns_level,omitempty"`
	MapsRoot    bool   `json:"maps_root,omitempty"`
}

// credsRec is the recorded form of domain.Creds.
type credsRec struct {
	processRec
	Old     credRec     `json:"old"`
	New     credRec     `json:"new"`
	InExec  bool        `json:"in_exec,omitempty"`
	Program *programRec `json:"program,omitempty"`
	// ProgramUnknown says that an execution has no program because the
	// sensor could not note it down.
	ProgramUnknown bool `json:"program_unknown,omitempty"`
	ProgramPath    text `json:"program_path,omitempty"`
	PathTruncated  bool `json:"program_path_truncated,omitempty"`
	Found          bool `json:"found,omitempty"`
	InPlace        bool `json:"in_place,omitempty"`
}

// codeFileRec is a file with the user and the group it belongs to.
type codeFileRec struct {
	exeRec
	Group uint32 `json:"group"`
}

// codeRec is the recorded form of domain.Code.
type codeRec struct {
	processRec
	File          codeFileRec `json:"file"`
	Path          text        `json:"path"`
	PathTruncated bool        `json:"path_truncated,omitempty"`
	Giver         *programRec `json:"giver,omitempty"`
	Helper        bool        `json:"helper,omitempty"`
	Executed      bool        `json:"executed,omitempty"`
	InExec        bool        `json:"in_exec,omitempty"`
}

// programRec is the recorded form of domain.Program.
type programRec struct {
	exeRec
	Group  uint32 `json:"group"`
	RunsAs uint32 `json:"runs_as"`
	Dir    dirRec `json:"dir"`
}

// dirRec is who the directory of a file belongs to.
type dirRec struct {
	Owner uint32 `json:"owner"`
	Group uint32 `json:"group"`
	Mode  uint32 `json:"mode"`
}

// moduleRec is the recorded form of domain.Module. The process is the one that
// asked for the load. File, Dir and the path are left out for a module that
// was not read from a file.
type moduleRec struct {
	processRec
	Name       text         `json:"name"`
	Release    text         `json:"release,omitempty"`
	Taints     uint64       `json:"taints,omitempty"`
	SigChecked bool         `json:"sig_checked,omitempty"`
	Signed     bool         `json:"signed,omitempty"`
	FromMemory bool         `json:"from_memory,omitempty"`
	File       *codeFileRec `json:"file,omitempty"`
	Dir        *dirRec      `json:"dir,omitempty"`
	Nameless   bool         `json:"nameless,omitempty"`
	Anonymous  bool         `json:"anonymous,omitempty"`
	Kept       bool         `json:"kept,omitempty"`
	Path       text         `json:"path,omitempty"`
	// PathTruncated says that the path did not fit in the record.
	PathTruncated bool `json:"path_truncated,omitempty"`
}

// bpfRec is the recorded form of domain.BPFProgram. The process is the one
// that asked for the load.
type bpfRec struct {
	processRec
	ID         uint32 `json:"id"`
	Type       uint32 `json:"type"`
	AttachType uint32 `json:"attach_type,omitempty"`
	Insns      uint32 `json:"insns,omitempty"`
	Name       text   `json:"name,omitempty"`
	AttachTo   text   `json:"attach_to,omitempty"`
}

// accountRec is the recorded form of domain.AccountChange. The process is the
// one that made the change. File is left out for a symbolic link, which has
// none yet.
type accountRec struct {
	processRec
	// Dir is the directory, as the kernel side numbers it: 1 is /etc and 2 is
	// /etc/sudoers.d.
	Dir           uint8 `json:"dir"`
	Name          text  `json:"name"`
	NameTruncated bool  `json:"name_truncated,omitempty"`
	// How is one of opened, written, cut, renamed, linked, symlinked and
	// linked-out.
	How            string       `json:"how"`
	Created        bool         `json:"created,omitempty"`
	WriteOnly      bool         `json:"write_only,omitempty"`
	Mapped         bool         `json:"mapped,omitempty"`
	Other          text         `json:"other,omitempty"`
	OtherTruncated bool         `json:"other_truncated,omitempty"`
	OtherHere      bool         `json:"other_here,omitempty"`
	File           *codeFileRec `json:"file,omitempty"`
	Links          uint32       `json:"links,omitempty"`
	Size           uint64       `json:"size,omitempty"`
}

// helpersRec is the recorded form of domain.Helpers.
type helpersRec struct {
	Paths []text `json:"paths"`
}

// podRec is the recorded form of domain.Pod. The name of the container is left
// out when it is not known.
type podRec struct {
	CgroupID  uint64 `json:"cgroup_id"`
	UID       text   `json:"uid"`
	Namespace text   `json:"namespace"`
	Name      text   `json:"name"`
	Container text   `json:"container,omitempty"`
}

// fromProgram converts the program of an execution to its recorded form. One
// that says nothing is left out.
func fromProgram(p domain.Program) *programRec {
	if p == (domain.Program{}) {
		return nil
	}
	return &programRec{
		exeRec: exeRec{Dev: p.File.Dev, Ino: p.File.Ino, Owner: p.Owner, Mode: p.Mode},
		Group:  p.Group,
		RunsAs: p.RunsAs,
		Dir:    dirRec{p.DirOwner, p.DirGroup, p.DirMode},
	}
}

// toProgram converts a recorded program back.
func (p *programRec) toProgram() domain.Program {
	if p == nil {
		return domain.Program{}
	}
	return domain.Program{
		File:  domain.FileID{Dev: p.Dev, Ino: p.Ino},
		Owner: p.Owner, Group: p.Group, Mode: p.Mode,
		RunsAs:   p.RunsAs,
		DirOwner: p.Dir.Owner, DirGroup: p.Dir.Group, DirMode: p.Dir.Mode,
	}
}

// fromCred converts one set of credentials to its recorded form.
func fromCred(c domain.Cred) credRec {
	return credRec{
		UID: c.UID, EUID: c.EUID, SUID: c.SUID, FSUID: c.FSUID,
		GID: c.GID, EGID: c.EGID, SGID: c.SGID, FSGID: c.FSGID,
		Effective:   uint64(c.Effective),
		Permitted:   uint64(c.Permitted),
		Inheritable: uint64(c.Inheritable),
		Bounding:    uint64(c.Bounding),
		Ambient:     uint64(c.Ambient),
		UserNS:      c.UserNS,
		UserNSLevel: c.UserNSLevel,
		MapsRoot:    c.MapsRoot,
	}
}

// toCred converts one recorded set of credentials back.
func (c credRec) toCred() domain.Cred {
	return domain.Cred{
		UID: c.UID, EUID: c.EUID, SUID: c.SUID, FSUID: c.FSUID,
		GID: c.GID, EGID: c.EGID, SGID: c.SGID, FSGID: c.FSGID,
		Effective:   domain.CapSet(c.Effective),
		Permitted:   domain.CapSet(c.Permitted),
		Inheritable: domain.CapSet(c.Inheritable),
		Bounding:    domain.CapSet(c.Bounding),
		Ambient:     domain.CapSet(c.Ambient),
		UserNS:      c.UserNS,
		UserNSLevel: c.UserNSLevel,
		MapsRoot:    c.MapsRoot,
	}
}

// exitRec is the recorded form of domain.Exit.
type exitRec struct {
	Proc procRec `json:"proc"`
	Code uint32  `json:"code"`
}

// snapshotRec is the recorded form of domain.Snapshot.
type snapshotRec struct {
	processRec
	ExePath       text   `json:"exe_path"`
	Args          []text `json:"args,omitempty"`
	ArgsTruncated bool   `json:"args_truncated,omitempty"`
}

// cgroupRec is the recorded form of domain.Cgroup.
type cgroupRec struct {
	ID            uint64 `json:"id"`
	Path          text   `json:"path"`
	PathTruncated bool   `json:"path_truncated,omitempty"`
	Existing      bool   `json:"existing,omitempty"`
}

// cgroupGoneRec is the recorded form of domain.CgroupGone.
type cgroupGoneRec struct {
	ID uint64 `json:"id"`
}

// text is a byte string that came from the kernel, chosen by whatever process
// is being watched. Linux does not require paths or process names to be UTF-8,
// and JSON strings cannot hold arbitrary bytes, so it is written as a JSON
// string when it is valid UTF-8 and as {"b64": "..."} otherwise. Either way
// the exact bytes survive a round trip.
//
// The JSON string is written in printable ASCII only: everything else is a
// \u escape. A recording therefore never carries a terminal control sequence
// or a character that reorders the text around it, whatever it is viewed
// with, and its spelling does not depend on the Unicode tables of the Go
// release that wrote it.
type text string

// rawText is the form text takes when it is not valid UTF-8.
type rawText struct {
	B64 string `json:"b64"`
}

// MarshalJSON implements json.Marshaler.
func (t text) MarshalJSON() ([]byte, error) {
	if utf8.ValidString(string(t)) {
		return asciijson.AppendString(make([]byte, 0, len(t)+2), string(t)), nil
	}
	return marshalPlain(rawText{B64: base64.StdEncoding.EncodeToString([]byte(t))})
}

// marshalPlain encodes v like json.Marshal but leaves <, > and & as they are:
// a recording is a log, not something embedded in HTML.
func marshalPlain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (t *text) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*t = text(s)
		return nil
	}
	var raw rawText
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("want a string or {\"b64\": ...}: %w", err)
	}
	b, err := base64.StdEncoding.DecodeString(raw.B64)
	if err != nil {
		return fmt.Errorf("decode b64: %w", err)
	}
	*t = text(b)
	return nil
}

// errNoPayload is returned for an event that lacks the payload its kind names.
var errNoPayload = errors.New("event without the payload of its kind")

// toRecord converts an event to its recorded form.
func toRecord(ev domain.Event) (record, error) {
	rec := record{V: Version, Kind: ev.Kind.String(), BootNs: ev.BootNs, Time: ev.Time.UTC()}
	if p := processOf(ev); p != nil {
		if err := checkStdio(p); err != nil {
			return record{}, err
		}
	}
	missing := false
	switch ev.Kind {
	case domain.KindExec:
		if missing = ev.Exec == nil; !missing {
			rec.Exec = &execRec{
				processRec:        fromProcess(ev.Exec.Process),
				Filename:          text(ev.Exec.Filename),
				FilenameTruncated: ev.Exec.FilenameTruncated,
				ExeName:           text(ev.Exec.ExeName),
				Args:              toTexts(ev.Exec.Args),
				ArgsTruncated:     ev.Exec.ArgsTruncated,
				Helper:            ev.Exec.Helper,
				Nameless:          ev.Exec.Nameless,
				Anonymous:         ev.Exec.Anonymous,
				ExeFS:             ev.Exec.ExeFS,
				Dir:               fromImageDir(ev.Exec.DirOwner, ev.Exec.DirMode),
			}
		}
	case domain.KindFork:
		if missing = ev.Fork == nil; !missing {
			fork := fromProcess(ev.Fork.Process)
			rec.Fork = &fork
		}
	case domain.KindExit:
		if missing = ev.Exit == nil; !missing {
			rec.Exit = &exitRec{Proc: procRec(ev.Exit.Proc), Code: ev.Exit.Code}
		}
	case domain.KindSnapshot:
		if missing = ev.Snapshot == nil; !missing {
			rec.Snapshot = &snapshotRec{
				processRec:    fromProcess(ev.Snapshot.Process),
				ExePath:       text(ev.Snapshot.ExePath),
				Args:          toTexts(ev.Snapshot.Args),
				ArgsTruncated: ev.Snapshot.ArgsTruncated,
			}
		}
	case domain.KindCgroup:
		if missing = ev.Cgroup == nil; !missing {
			rec.Cgroup = &cgroupRec{
				ID:            ev.Cgroup.ID,
				Path:          text(ev.Cgroup.Path),
				PathTruncated: ev.Cgroup.PathTruncated,
				Existing:      ev.Cgroup.Existing,
			}
		}
	case domain.KindCgroupGone:
		if missing = ev.CgroupGone == nil; !missing {
			rec.CgroupGone = &cgroupGoneRec{ID: ev.CgroupGone.ID}
		}
	case domain.KindLoss:
		// A loss that lost nothing has no spelling: an empty object would be
		// left out of the line.
		if missing = ev.Loss == nil || len(ev.Loss.Lost) == 0; !missing {
			rec.Loss = make(map[string]uint64, len(ev.Loss.Lost))
			for kind, n := range ev.Loss.Lost {
				name := kind.String()
				if _, known := domain.ParseKind(name); !known {
					return record{}, fmt.Errorf("cannot record the loss of events of kind %s", name)
				}
				rec.Loss[name] = n
			}
		}
	case domain.KindHoldings:
		if missing = ev.Holdings == nil; !missing {
			h, err := fromHoldings(ev.Holdings)
			if err != nil {
				return record{}, err
			}
			rec.Holdings = h
		}
	case domain.KindCreds:
		if missing = ev.Creds == nil; !missing {
			rec.Creds = &credsRec{
				processRec: fromProcess(ev.Creds.Process),
				Old:        fromCred(ev.Creds.Old),
				New:        fromCred(ev.Creds.New),
				InExec:     ev.Creds.InExec,
				Program:    fromProgram(ev.Creds.Program),

				ProgramPath:    text(ev.Creds.ProgramPath),
				PathTruncated:  ev.Creds.ProgramPathTruncated,
				ProgramUnknown: ev.Creds.ProgramUnknown,
				Found:          ev.Creds.Found,
				InPlace:        ev.Creds.InPlace,
			}
		}
	case domain.KindCode:
		if missing = ev.Code == nil; !missing {
			c := ev.Code
			rec.Code = &codeRec{
				processRec:    fromProcess(c.Process),
				File:          codeFileRec{exeRec{Dev: c.File.Dev, Ino: c.File.Ino, Owner: c.Owner, Mode: c.Mode}, c.Group},
				Path:          text(c.Path),
				PathTruncated: c.PathTruncated,
				Giver:         fromProgram(c.Giver),
				Helper:        c.Helper,
				Executed:      c.Executed,
				InExec:        c.InExec,
			}
		}
	case domain.KindHelpers:
		if missing = ev.Helpers == nil; !missing {
			rec.Helpers = &helpersRec{Paths: make([]text, len(ev.Helpers.Paths))}
			for i, path := range ev.Helpers.Paths {
				rec.Helpers.Paths[i] = text(path)
			}
		}
	case domain.KindRefused:
		if missing = ev.Refused == nil; !missing {
			r := ev.Refused
			rec.Refused = &refusedRec{
				processRec:        fromProcess(r.Process),
				File:              codeFileRec{exeRec{Dev: r.File.Dev, Ino: r.File.Ino, Owner: r.FileOwner, Mode: r.FileMode}, r.FileGroup},
				FileLayer:         fromLayer(r.FileLayer),
				FileSize:          r.FileSize,
				Filename:          text(r.Filename),
				FilenameTruncated: r.FilenameTruncated,
				Name:              text(r.Name),
				Asker:             text(r.Asker),
				ByFile:            r.ByFile,
				ByAsker:           r.ByAsker,
			}
		}
	case domain.KindPod:
		if missing = ev.Pod == nil; !missing {
			p := ev.Pod
			rec.Pod = &podRec{CgroupID: p.CgroupID, UID: text(p.UID), Namespace: text(p.Namespace), Name: text(p.Name), Container: text(p.Container)}
		}
	case domain.KindModule:
		if missing = ev.Module == nil; !missing {
			rec.Module = fromModule(ev.Module)
		}
	case domain.KindBPF:
		if missing = ev.BPF == nil; !missing {
			b := ev.BPF
			rec.BPF = &bpfRec{
				processRec: fromProcess(b.Process),
				ID:         b.ID,
				Type:       b.Type,
				AttachType: b.AttachType,
				Insns:      b.Insns,
				Name:       text(b.Name),
				AttachTo:   text(b.AttachTo),
			}
		}
	case domain.KindAccount:
		if missing = ev.Account == nil; !missing {
			c, err := fromAccount(ev.Account)
			if err != nil {
				return record{}, err
			}
			rec.Account = c
		}
	default:
		return record{}, fmt.Errorf("cannot record an event of kind %s", ev.Kind)
	}
	if missing {
		return record{}, fmt.Errorf("%s %w", ev.Kind, errNoPayload)
	}
	return rec, nil
}

// fromModule converts a module that the kernel took to its recorded form.
func fromModule(m *domain.Module) *moduleRec {
	rec := &moduleRec{
		processRec: fromProcess(m.Process),
		Name:       text(m.Name),
		Release:    text(m.Release),
		Taints:     m.Taints,
		SigChecked: m.SigChecked,
		Signed:     m.Signed,
		FromMemory: m.FromMemory,
	}
	if m.FromFile {
		rec.File = &codeFileRec{exeRec{Dev: m.File.Dev, Ino: m.File.Ino, Owner: m.Owner, Mode: m.Mode}, m.Group}
		rec.Dir = &dirRec{Owner: m.DirOwner, Group: m.DirGroup, Mode: m.DirMode}
		rec.Nameless, rec.Anonymous, rec.Kept = m.Nameless, m.Anonymous, m.Kept
		rec.Path, rec.PathTruncated = text(m.Path), m.PathTruncated
	}
	return rec
}

// toModule is the inverse of fromModule.
func (rec *moduleRec) toModule() (*domain.Module, error) {
	p, err := rec.toProcess()
	if err != nil {
		return nil, err
	}
	m := &domain.Module{
		Process:    p,
		Name:       string(rec.Name),
		Release:    string(rec.Release),
		Taints:     rec.Taints,
		SigChecked: rec.SigChecked,
		Signed:     rec.Signed,
		FromFile:   rec.File != nil,
		FromMemory: rec.FromMemory && rec.File == nil,
	}
	if f := rec.File; f != nil {
		m.File = domain.FileID{Dev: f.Dev, Ino: f.Ino}
		m.Owner, m.Group, m.Mode = f.Owner, f.Group, f.Mode
		if d := rec.Dir; d != nil {
			m.DirOwner, m.DirGroup, m.DirMode = d.Owner, d.Group, d.Mode
		}
		m.Nameless, m.Anonymous, m.Kept = rec.Nameless, rec.Anonymous, rec.Kept
		m.Path, m.PathTruncated = string(rec.Path), rec.PathTruncated
	}
	return m, nil
}

// fromAccount converts a change to a file of the accounts to its recorded
// form.
func fromAccount(c *domain.AccountChange) (*accountRec, error) {
	how := c.How.String()
	if how == "" {
		return nil, fmt.Errorf("cannot record a change to a file of kind %d", c.How)
	}
	rec := &accountRec{
		processRec:     fromProcess(c.Process),
		Dir:            uint8(c.Dir),
		Name:           text(c.Name),
		NameTruncated:  c.NameTruncated,
		How:            how,
		Created:        c.Created,
		WriteOnly:      c.WriteOnly,
		Mapped:         c.Mapped,
		Other:          text(c.Other),
		OtherTruncated: c.OtherTruncated,
		OtherHere:      c.OtherHere,
		Links:          c.Links,
		Size:           c.Size,
	}
	if !c.File.IsZero() {
		rec.File = &codeFileRec{exeRec{Dev: c.File.Dev, Ino: c.File.Ino, Owner: c.Owner, Mode: c.Mode}, c.Group}
	}
	return rec, nil
}

// toAccount is the inverse of fromAccount.
func (rec *accountRec) toAccount() (*domain.AccountChange, error) {
	p, err := rec.toProcess()
	if err != nil {
		return nil, err
	}
	how, ok := domain.ParseAccountHow(rec.How)
	if !ok {
		return nil, fmt.Errorf("unknown way to change a file %q", rec.How)
	}
	c := &domain.AccountChange{
		Process:        p,
		Dir:            domain.AccountDir(rec.Dir),
		Name:           string(rec.Name),
		NameTruncated:  rec.NameTruncated,
		How:            how,
		Created:        rec.Created,
		WriteOnly:      rec.WriteOnly,
		Mapped:         rec.Mapped,
		Other:          string(rec.Other),
		OtherTruncated: rec.OtherTruncated,
		OtherHere:      rec.OtherHere,
		Links:          rec.Links,
		Size:           rec.Size,
	}
	if f := rec.File; f != nil {
		c.File = domain.FileID{Dev: f.Dev, Ino: f.Ino}
		c.Owner, c.Group, c.Mode = f.Owner, f.Group, f.Mode
	}
	return c, nil
}

// errClosedHolding is a holding that names no file: the kernel reports only
// files that are open.
var errClosedHolding = errors.New("a file that is held cannot be closed")

// fromHoldings converts the answer to a question to its recorded form.
func fromHoldings(h *domain.Holdings) (*holdingsRec, error) {
	rec := &holdingsRec{Truncated: h.Truncated}
	for _, f := range h.Files {
		rec.Files = append(rec.Files, fileRec(f))
	}
	for _, p := range h.Procs {
		rec.Procs = append(rec.Procs, procRec(p))
	}
	for i := range h.Held {
		held := &h.Held[i]
		if !held.Open() {
			return nil, errClosedHolding
		}
		out := heldRec{Proc: procRec(held.Proc), FD: held.FD, File: fromDescriptor(held.Descriptor)}
		if !held.Peer.IsZero() {
			peer := fileRec(held.Peer)
			out.Peer = &peer
		}
		rec.Held = append(rec.Held, out)
	}
	return rec, nil
}

// toHoldings converts a recorded answer back.
func (rec *holdingsRec) toHoldings() (*domain.Holdings, error) {
	h := &domain.Holdings{Truncated: rec.Truncated}
	for _, f := range rec.Files {
		h.Files = append(h.Files, domain.FileID(f))
	}
	for _, p := range rec.Procs {
		h.Procs = append(h.Procs, domain.ProcKey(p))
	}
	for i := range rec.Held {
		held := &rec.Held[i]
		d, err := held.File.toDescriptor()
		if err != nil {
			return nil, err
		}
		if !d.Open() {
			return nil, errClosedHolding
		}
		out := domain.Holding{Proc: domain.ProcKey(held.Proc), FD: held.FD, Descriptor: d}
		if held.Peer != nil {
			out.Peer = domain.FileID(*held.Peer)
		}
		h.Held = append(h.Held, out)
	}
	return h, nil
}

// toEvent converts a recorded line back to an event, rejecting anything a
// writer of this version would not have produced.
func (rec record) toEvent() (domain.Event, error) {
	if rec.V != Version {
		return domain.Event{}, fmt.Errorf("format version %d is not supported (this build reads version %d)", rec.V, Version)
	}
	kind, ok := domain.ParseKind(rec.Kind)
	if !ok {
		return domain.Event{}, fmt.Errorf("unknown event kind %q", rec.Kind)
	}
	ev := domain.Event{Kind: kind, BootNs: rec.BootNs, Time: rec.Time.UTC()}
	missing := false
	switch kind {
	case domain.KindExec:
		if missing = rec.Exec == nil; !missing {
			p, err := rec.Exec.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Exec = &domain.Exec{
				Process:           p,
				Filename:          string(rec.Exec.Filename),
				FilenameTruncated: rec.Exec.FilenameTruncated,
				ExeName:           string(rec.Exec.ExeName),
				Args:              fromTexts(rec.Exec.Args),
				ArgsTruncated:     rec.Exec.ArgsTruncated,
				Helper:            rec.Exec.Helper,
				Nameless:          rec.Exec.Nameless,
				Anonymous:         rec.Exec.Anonymous,
				ExeFS:             rec.Exec.ExeFS,
			}
			ev.Exec.DirOwner, ev.Exec.DirMode = rec.Exec.Dir.toImageDir()
		}
	case domain.KindFork:
		if missing = rec.Fork == nil; !missing {
			p, err := rec.Fork.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Fork = &domain.Fork{Process: p}
		}
	case domain.KindExit:
		if missing = rec.Exit == nil; !missing {
			ev.Exit = &domain.Exit{Proc: domain.ProcKey(rec.Exit.Proc), Code: rec.Exit.Code}
		}
	case domain.KindSnapshot:
		if missing = rec.Snapshot == nil; !missing {
			p, err := rec.Snapshot.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Snapshot = &domain.Snapshot{
				Process:       p,
				ExePath:       string(rec.Snapshot.ExePath),
				Args:          fromTexts(rec.Snapshot.Args),
				ArgsTruncated: rec.Snapshot.ArgsTruncated,
			}
		}
	case domain.KindCgroup:
		if missing = rec.Cgroup == nil; !missing {
			ev.Cgroup = &domain.Cgroup{
				ID:            rec.Cgroup.ID,
				Path:          string(rec.Cgroup.Path),
				PathTruncated: rec.Cgroup.PathTruncated,
				Existing:      rec.Cgroup.Existing,
			}
		}
	case domain.KindCgroupGone:
		if missing = rec.CgroupGone == nil; !missing {
			ev.CgroupGone = &domain.CgroupGone{ID: rec.CgroupGone.ID}
		}
	case domain.KindLoss:
		if missing = len(rec.Loss) == 0; !missing {
			lost := make(map[domain.Kind]uint64, len(rec.Loss))
			for name, n := range rec.Loss {
				lostKind, ok := domain.ParseKind(name)
				if !ok {
					return domain.Event{}, fmt.Errorf("loss of an unknown event kind %q", name)
				}
				lost[lostKind] = n
			}
			ev.Loss = &domain.Loss{Lost: lost}
		}
	case domain.KindHoldings:
		if missing = rec.Holdings == nil; !missing {
			h, err := rec.Holdings.toHoldings()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Holdings = h
		}
	case domain.KindCreds:
		if missing = rec.Creds == nil; !missing {
			p, err := rec.Creds.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Creds = &domain.Creds{
				Process: p,
				Old:     rec.Creds.Old.toCred(),
				New:     rec.Creds.New.toCred(),
				InExec:  rec.Creds.InExec,
				Program: rec.Creds.Program.toProgram(),

				ProgramPath:    string(rec.Creds.ProgramPath),
				ProgramUnknown: rec.Creds.ProgramUnknown,
				Found:          rec.Creds.Found,
				InPlace:        rec.Creds.InPlace,

				ProgramPathTruncated: rec.Creds.PathTruncated,
			}
		}
	case domain.KindCode:
		if missing = rec.Code == nil; !missing {
			c := rec.Code
			p, err := c.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Code = &domain.Code{
				Process:       p,
				File:          domain.FileID{Dev: c.File.Dev, Ino: c.File.Ino},
				Owner:         c.File.Owner,
				Group:         c.File.Group,
				Mode:          c.File.Mode,
				Path:          string(c.Path),
				PathTruncated: c.PathTruncated,
				Giver:         c.Giver.toProgram(),
				Helper:        c.Helper,
				Executed:      c.Executed,
				InExec:        c.InExec,
			}
		}
	case domain.KindHelpers:
		if missing = rec.Helpers == nil; !missing {
			ev.Helpers = &domain.Helpers{Paths: make([]string, len(rec.Helpers.Paths))}
			for i, path := range rec.Helpers.Paths {
				ev.Helpers.Paths[i] = string(path)
			}
		}
	case domain.KindRefused:
		if missing = rec.Refused == nil; !missing {
			r := rec.Refused
			p, err := r.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Refused = &domain.Refused{
				Process:           p,
				File:              domain.FileID{Dev: r.File.Dev, Ino: r.File.Ino},
				FileLayer:         r.FileLayer.toLayer(),
				FileSize:          r.FileSize,
				FileOwner:         r.File.Owner,
				FileGroup:         r.File.Group,
				FileMode:          r.File.Mode,
				Filename:          string(r.Filename),
				FilenameTruncated: r.FilenameTruncated,
				Name:              string(r.Name),
				Asker:             string(r.Asker),
				ByFile:            r.ByFile,
				ByAsker:           r.ByAsker,
			}
		}
	case domain.KindPod:
		if missing = rec.Pod == nil; !missing {
			p := rec.Pod
			ev.Pod = &domain.Pod{CgroupID: p.CgroupID, UID: string(p.UID), Namespace: string(p.Namespace), Name: string(p.Name), Container: string(p.Container)}
		}
	case domain.KindModule:
		if missing = rec.Module == nil; !missing {
			m, err := rec.Module.toModule()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Module = m
		}
	case domain.KindBPF:
		if missing = rec.BPF == nil; !missing {
			b := rec.BPF
			p, err := b.toProcess()
			if err != nil {
				return domain.Event{}, err
			}
			ev.BPF = &domain.BPFProgram{
				Process:    p,
				ID:         b.ID,
				Type:       b.Type,
				AttachType: b.AttachType,
				Insns:      b.Insns,
				Name:       string(b.Name),
				AttachTo:   string(b.AttachTo),
			}
		}
	case domain.KindAccount:
		if missing = rec.Account == nil; !missing {
			c, err := rec.Account.toAccount()
			if err != nil {
				return domain.Event{}, err
			}
			ev.Account = c
		}
	}
	if missing {
		return domain.Event{}, fmt.Errorf("%s event without its %q object", kind, rec.Kind)
	}
	if p := processOf(ev); p != nil {
		if err := checkStdio(p); err != nil {
			return domain.Event{}, err
		}
	}
	return ev, nil
}

// processOf returns the facts about a process that an event carries, or nil.
func processOf(ev domain.Event) *domain.Process {
	switch {
	case ev.Exec != nil:
		return &ev.Exec.Process
	case ev.Fork != nil:
		return &ev.Fork.Process
	case ev.Snapshot != nil:
		return &ev.Snapshot.Process
	case ev.Creds != nil:
		return &ev.Creds.Process
	case ev.Code != nil:
		return &ev.Code.Process
	case ev.Refused != nil:
		return &ev.Refused.Process
	case ev.Module != nil:
		return &ev.Module.Process
	case ev.BPF != nil:
		return &ev.BPF.Process
	case ev.Account != nil:
		return &ev.Account.Process
	default:
		return nil
	}
}

// checkStdio refuses descriptors that the kernel side never produces. It is
// applied to what is written and to what is read, so that neither end can be
// made to carry them.
//
// A closed descriptor says nothing else, and only a socket has a socket
// described. An address has the family of its socket, and only an internet
// socket has addresses. A zone is refused outright: it is free text inside an
// address, the one place a recording could hide bytes that are later shown as
// part of a number.
func checkStdio(p *domain.Process) error {
	for fd := range p.Stdio {
		d := &p.Stdio[fd]
		if !d.Open() && *d != (domain.Descriptor{}) {
			return fmt.Errorf("descriptor %d: a closed descriptor that describes a file", fd)
		}
		if !d.Sock.IsZero() && d.Type() != domain.FileSocket {
			return fmt.Errorf("descriptor %d: a socket described on a file that is not one", fd)
		}
		s := &d.Sock
		for _, end := range [...]netip.AddrPort{s.Local, s.Remote} {
			if !end.IsValid() {
				continue
			}
			addr := end.Addr()
			switch {
			case addr.Zone() != "":
				return fmt.Errorf("descriptor %d: a socket address with a zone", fd)
			case s.Family == domain.AFInet && addr.Is4():
			case s.Family == domain.AFInet6 && addr.Is6():
			default:
				return fmt.Errorf("descriptor %d: the address %s does not belong to a socket of family %d", fd, end, s.Family)
			}
		}
	}
	return nil
}

// fromProcess converts the facts about a process to their recorded form.
func fromProcess(p domain.Process) processRec {
	return processRec{
		Proc:         procRec(p.Key),
		Parent:       procRec(p.Parent),
		UID:          p.UID,
		EUID:         p.EUID,
		Comm:         text(p.Comm),
		Exe:          exeRec{Dev: p.Exe.Dev, Ino: p.Exe.Ino, Owner: p.ExeOwner, Mode: p.ExeMode},
		Layer:        fromLayer(p.ExeLayer),
		ExeSize:      p.ExeSize,
		KernelThread: p.KernelThread,
		CgroupID:     p.CgroupID,
		MntNS:        p.MntNS,
		PidNS:        p.PidNS,
		Stdio:        [domain.StdioFDs]*fdRec{fromDescriptor(p.Stdio[0]), fromDescriptor(p.Stdio[1]), fromDescriptor(p.Stdio[2])},
	}
}

// fromDescriptor converts a descriptor to its recorded form: nil when it is
// closed.
func fromDescriptor(d domain.Descriptor) *fdRec {
	if d == (domain.Descriptor{}) {
		return nil
	}
	rec := &fdRec{Dev: d.File.Dev, Ino: d.File.Ino, Mode: d.Mode, Rdev: d.Rdev, FS: d.FSMagic, Flags: d.Flags}
	if s := d.Sock; !s.IsZero() {
		rec.Sock = &sockRec{Family: s.Family, Type: s.Type, Protocol: s.Protocol, State: s.State, Local: endText(s.Local), Remote: endText(s.Remote)}
	}
	return rec
}

// endText writes one end of a socket, or nothing when it is not known.
func endText(end netip.AddrPort) string {
	if !end.IsValid() {
		return ""
	}
	return end.String()
}

// toDescriptor converts a recorded descriptor back.
func (rec *fdRec) toDescriptor() (domain.Descriptor, error) {
	if rec == nil {
		return domain.Descriptor{}, nil
	}
	d := domain.Descriptor{
		File:    domain.FileID{Dev: rec.Dev, Ino: rec.Ino},
		Mode:    rec.Mode,
		Rdev:    rec.Rdev,
		FSMagic: rec.FS,
		Flags:   rec.Flags,
	}
	if s := rec.Sock; s != nil {
		d.Sock = domain.Socket{Family: s.Family, Type: s.Type, Protocol: s.Protocol, State: s.State}
		var err error
		if d.Sock.Local, err = parseEnd(s.Local); err != nil {
			return domain.Descriptor{}, err
		}
		if d.Sock.Remote, err = parseEnd(s.Remote); err != nil {
			return domain.Descriptor{}, err
		}
	}
	return d, nil
}

// parseEnd is the inverse of endText.
func parseEnd(s string) (netip.AddrPort, error) {
	if s == "" {
		return netip.AddrPort{}, nil
	}
	end, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("socket address: %w", err)
	}
	return end, nil
}

// toProcess converts recorded facts about a process back.
func (p processRec) toProcess() (domain.Process, error) {
	var stdio [domain.StdioFDs]domain.Descriptor
	for fd, rec := range p.Stdio {
		d, err := rec.toDescriptor()
		if err != nil {
			return domain.Process{}, fmt.Errorf("descriptor %d: %w", fd, err)
		}
		stdio[fd] = d
	}
	return domain.Process{
		Stdio:        stdio,
		Key:          domain.ProcKey(p.Proc),
		Parent:       domain.ProcKey(p.Parent),
		UID:          p.UID,
		EUID:         p.EUID,
		Comm:         string(p.Comm),
		Exe:          domain.FileID{Dev: p.Exe.Dev, Ino: p.Exe.Ino},
		ExeLayer:     p.Layer.toLayer(),
		ExeSize:      p.ExeSize,
		ExeOwner:     p.Exe.Owner,
		ExeMode:      p.Exe.Mode,
		KernelThread: p.KernelThread,
		CgroupID:     p.CgroupID,
		MntNS:        p.MntNS,
		PidNS:        p.PidNS,
	}, nil
}

// toTexts converts a list of byte strings to its recorded form. An empty list
// is nil, which is left out of the line.
func toTexts(in []string) []text {
	if len(in) == 0 {
		return nil
	}
	out := make([]text, len(in))
	for i, s := range in {
		out[i] = text(s)
	}
	return out
}

// fromTexts is the inverse of toTexts.
func fromTexts(in []text) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = string(s)
	}
	return out
}
