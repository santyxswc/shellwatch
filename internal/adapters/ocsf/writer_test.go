/*
 * @file writer_test.go
 * @brief Tests and fuzz target of what the writer puts in each attribute of an alert and of a loss.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"bytes"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// boot is the id of the boot of the machine of the tests.
const boot = "0b5c1f9e-1111-2222-3333-444455556666"

// itoa writes a number, for the name of a place in a list.
func itoa(n int) string { return strconv.Itoa(n) }

func TestTheAttributesOfADirectShell(t *testing.T) {
	expect(t, written(t, origin(), directShell()), map[string]string{
		"class_uid":                  "2004",
		"class_name":                 `"Detection Finding"`,
		"category_uid":               "2",
		"category_name":              `"Findings"`,
		"activity_id":                "1",
		"activity_name":              `"Create"`,
		"type_uid":                   "200401",
		"type_name":                  `"Detection Finding: Create"`,
		"time":                       "1767323045000",
		"time_dt":                    `"2026-01-02T03:04:05.000006789Z"`,
		"severity_id":                "5",
		"severity":                   `"Critical"`,
		"status_id":                  "1",
		"status":                     `"New"`,
		"is_alert":                   "true",
		"message":                    `"direct-shell: bash (pid 42): first reason; second reason"`,
		"metadata":                   `{"product":{"name":"shellwatch","vendor_name":"shellwatch","version":"1.2.3"},"profiles":["host","datetime"],"sequence":1,"uid":"RUN42-1","version":"1.10.0"}`,
		"finding_info.uid":           `"RUN42-incident-1"`,
		"finding_info.title":         `"direct-shell: bash (pid 42)"`,
		"finding_info.desc":          `"first reason; second reason"`,
		"finding_info.created_time":  "1767323045000",
		"finding_info.modified_time": "null",
		"finding_info.analytic":      `{"desc":"Standard input, output or error of a process is a network socket.","name":"direct-shell","type":"Rule","type_id":1,"uid":"R1"}`,
		"finding_info.attacks": `[{"sub_technique":{"name":"Unix Shell","uid":"T1059.004"},"tactic":{"name":"Execution","uid":"TA0002"},` +
			`"technique":{"name":"Command and Scripting Interpreter","uid":"T1059"}}]`,
		"device":                              `{"boot_uid":"` + boot + `","hostname":"web-01","type":"Unknown","type_id":0}`,
		"actor":                               `{"process":{"name":"bash","pid":42,"uid":"` + boot + `-42-3540000000000"},"user":{"uid":"1000"}}`,
		"evidences.0.name":                    `"subject"`,
		"evidences.0.process.pid":             "42",
		"evidences.0.process.uid":             `"` + boot + `-42-3540000000000"`,
		"evidences.0.process.name":            `"bash"`,
		"evidences.0.process.cmd_line":        `"bash -i"`,
		"evidences.0.process.file":            `{"name":"bash","path":"/usr/bin/bash","type_id":1}`,
		"evidences.0.process.user":            `{"uid":"1001"}`,
		"evidences.0.process.created_time":    "1767322985000",
		"evidences.0.process.created_time_dt": `"2026-01-02T03:03:05.000006789Z"`,
		"evidences.0.process.parent_process":  `{"name":"sshd","path":"/usr/sbin/sshd","pid":7,"uid":"` + boot + `-7-3540000000000"}`,
		"evidences.0.process.ancestry": `[{"name":"sshd","path":"/usr/sbin/sshd","pid":7,"uid":"` + boot + `-7-3540000000000"},` +
			`{"name":"systemd","path":"/usr/lib/systemd/systemd","pid":1,"uid":"` + boot + `-1-0"}]`,
		"evidences.0.src_endpoint":    `{"ip":"10.0.0.5","port":40000}`,
		"evidences.0.dst_endpoint":    `{"ip":"10.0.0.9","port":4444}`,
		"evidences.0.connection_info": `{"direction_id":0,"protocol_name":"tcp","protocol_num":6,"protocol_ver_id":4}`,
		"evidences.0.container":       `{"uid":"3f2a9c1d3f2a"}`,
		"evidences.0.file":            "null",
		"evidences.1":                 "null",
		"unmapped": `{"args":["bash","-i"],"cgroup":"/system.slice/ssh.service","file":"/usr/bin/bash","image":"bash",` +
			`"incident":{"change":"opened","id":1,"root_entity_id":"` + boot + `-42-3540000000000","rules":["R1"],"signals":1},` +
			`"lineage_complete":true,"reasons":["first reason","second reason"],"stdio":["socket","socket","closed"],"trigger":"exec"}`,
	})
}

func TestTheSeveritiesHaveTheNumbersOfTheSchema(t *testing.T) {
	for severity, want := range map[detect.Severity][2]string{
		detect.SeverityLow: {"2", `"Low"`}, detect.SeverityMedium: {"3", `"Medium"`},
		detect.SeverityHigh: {"4", `"High"`}, detect.SeverityCritical: {"5", `"Critical"`},
		detect.Severity(9): {"0", `"Unknown"`},
	} {
		a := subject(detect.DirectShell)
		a.Severity = severity
		expect(t, written(t, origin(), a), map[string]string{"severity_id": want[0], "severity": want[1]})
	}
}

// An incident is one finding. The alert that opens it creates the finding, and
// every other one updates it: the schema has no more than that, and the change
// is said in words next to it.
func TestTheAlertThatOpensAnIncidentCreatesTheFindingAndTheOthersUpdateIt(t *testing.T) {
	for change, created := range map[detect.Change]bool{
		detect.Opened: true, detect.Escalated: false, detect.Repeated: false, detect.Located: false,
	} {
		a := directShell()
		a.Change, a.Incident = change, 7
		want := map[string]string{
			"activity_id": "2", "activity_name": `"Update"`, "type_uid": "200402", "type_name": `"Detection Finding: Update"`,
			"finding_info.created_time": "null", "finding_info.modified_time": "1767323045000",
			"finding_info.uid": `"RUN42-incident-7"`, "unmapped.incident.change": `"` + change.String() + `"`,
			"unmapped.incident.id": "7",
		}
		if created {
			want["activity_id"], want["activity_name"] = "1", `"Create"`
			want["type_uid"], want["type_name"] = "200401", `"Detection Finding: Create"`
			want["finding_info.created_time"], want["finding_info.modified_time"] = "1767323045000", "null"
		}
		expect(t, written(t, origin(), a), want)
	}
}

func TestAnExecutionThatWasRefusedIsSaidToBeBlocked(t *testing.T) {
	expect(t, written(t, origin(), refusedShell()), map[string]string{
		"activity_id": "1", "type_uid": "200401",
		"action_id": "2", "action": `"Denied"`, "disposition_id": "2", "disposition": `"Blocked"`,
		"metadata.profiles":          `["host","datetime","security_control"]`,
		"evidences.0.process.name":   `"nc"`,
		"evidences.0.file":           `{"name":"sh","owner":{"uid":"0"},"path":"/bin/sh","type_id":1,"uid":"700"}`,
		"unmapped.file_gid":          `"0"`,
		"unmapped.file_mode":         `"0755"`,
		"unmapped.trigger":           `"refused"`,
		"unmapped.refused":           `{"by_asker":false,"by_file":true,"file":"/bin/sh","image":"dash"}`,
		"unmapped.incident.change":   `"opened"`,
		"unmapped.incident.refusals": "1",
		"unmapped.reasons.2":         `"the execution was refused"`,
	})

	// A refusal in an incident that was open updates the finding, and the
	// change says which update it is.
	later := refusedShell()
	later.Change, later.Refusals, later.Refused.ByFile, later.Refused.ByAsker = detect.Refused, 3, false, true
	// What the process gave is written as it gave it, and is not the path of a
	// file when it does not say where it starts.
	later.Refused.Filename = "./id"
	expect(t, written(t, origin(), later), map[string]string{
		"activity_id": "2", "activity_name": `"Update"`, "type_uid": "200402",
		"action_id": "2", "disposition_id": "2",
		"evidences.0.file":           `{"name":"","owner":{"uid":"0"},"type_id":1,"uid":"700"}`,
		"unmapped.refused":           `{"by_asker":true,"by_file":false,"file":"./id","image":"dash"}`,
		"unmapped.incident.change":   `"refused"`,
		"unmapped.incident.refusals": "3",
	})

	cut := refusedShell()
	cut.Refused.FilenameTruncated = true
	expect(t, written(t, origin(), cut), map[string]string{
		"evidences.0.file.path": "null",
		"unmapped.refused":      `{"by_asker":false,"by_file":true,"file":"/bin/sh","file_truncated":true,"image":"dash"}`,
	})

	// A replay names no machine, and the profile of what was done is there
	// all the same.
	expect(t, written(t, Origin{Version: "1.2.3"}, refusedShell()), map[string]string{
		"metadata.profiles": `["host","datetime","security_control"]`, "disposition_id": "2",
	})

	// An alert that refused nothing says nothing of it: the sensor only
	// watched.
	expect(t, written(t, origin(), directShell()), map[string]string{
		"action_id": "null", "action": "null", "disposition_id": "null", "disposition": "null",
		"unmapped.refused": "null", "unmapped.incident.refusals": "null", "metadata.profiles": `["host","datetime"]`,
	})
}

func TestHowManyTimesAnAlertWasSaidIsWritten(t *testing.T) {
	a := directShell()
	a.Change, a.Times = detect.Repeated, 100
	expect(t, written(t, origin(), a), map[string]string{"unmapped.incident.times": "100"})
}

func TestARelayIsAnEvidenceWithItsConnection(t *testing.T) {
	a := relayedShell()
	a.Relays[0].ExeLayer = domain.FileID{Dev: 3, Ino: 77}
	got := written(t, Origin{}, a)
	expect(t, got, map[string]string{
		"evidences.0.name":         `"subject"`,
		"evidences.0.src_endpoint": `{"ip":"10.0.0.5","port":40002}`,
		"evidences.0.dst_endpoint": `{"ip":"192.0.2.1","port":9001}`,
		"evidences.1": `{"connection_info":{"direction_id":0,"protocol_name":"tcp","protocol_num":6,"protocol_ver_id":4},` +
			`"dst_endpoint":{"ip":"192.0.2.1","port":9001},"name":"relay",` +
			`"process":{"name":"nc","path":"/usr/bin/nc.openbsd","pid":50,"uid":"50-3540000000000"},` +
			`"src_endpoint":{"ip":"10.0.0.5","port":40002}}`,
		"unmapped.relays": `[{"entity_id":"50-3540000000000","input":true,"input_via_entity_id":"51-3540000000000",` +
			`"layer_inode":"77","output":true,"output_via_entity_id":"52-3540000000000"}]`,
	})

	// A relay that listens has no other end, and one with a socket of the
	// machine has no address at all.
	a.Relays = []detect.Relay{
		{Key: key(50), Socket: domain.Socket{Family: domain.AFInet, Protocol: 6, Local: netip.MustParseAddrPort("0.0.0.0:80")}},
		{Key: key(53)},
	}
	got = written(t, Origin{}, a)
	expect(t, got, map[string]string{
		"evidences.0.src_endpoint": "null",
		"evidences.1": `{"connection_info":{"direction_id":0,"protocol_name":"tcp","protocol_num":6,"protocol_ver_id":4},"name":"relay",` +
			`"process":{"pid":50,"uid":"50-3540000000000"},"src_endpoint":{"ip":"0.0.0.0","port":80}}`,
		"evidences.2": `{"name":"relay","process":{"pid":53,"uid":"53-3540000000000"}}`,
		"unmapped.relays": `[{"entity_id":"50-3540000000000","input":false,"output":false},` +
			`{"entity_id":"53-3540000000000","input":false,"output":false}]`,
	})
	if problems := broken(t, got); len(problems) != 0 {
		t.Errorf("against the schema: %v", problems)
	}
}

func TestTheEndsOfTheConnection(t *testing.T) {
	tests := []struct {
		name                     string
		peer                     string
		local, remote            string // the socket, when there is one
		protocol                 uint16
		source, destination, how string
	}{
		{name: "no peer", local: "10.0.0.5:1", remote: "10.0.0.9:2", protocol: 6,
			source: "null", destination: "null", how: "null"},
		{name: "a peer with no socket to match", peer: "10.0.0.9:4444", local: "10.0.0.5:1", remote: "10.0.0.9:2",
			protocol: 6, source: "null", destination: `{"ip":"10.0.0.9","port":4444}`, how: `{"direction_id":0,"protocol_ver_id":4}`},
		{name: "IPv4 mapped into IPv6", peer: "[::ffff:10.0.0.9]:4444", local: "[::ffff:10.0.0.5]:5",
			remote: "[::ffff:10.0.0.9]:4444", protocol: 6, source: `{"ip":"10.0.0.5","port":5}`,
			destination: `{"ip":"10.0.0.9","port":4444}`, how: `{"direction_id":0,"protocol_name":"tcp","protocol_num":6,"protocol_ver_id":4}`},
		{name: "IPv6 with a zone", peer: "[fe80::9%eth0]:4444", local: "[fe80::5%eth0]:5", remote: "[fe80::9%eth0]:4444",
			protocol: 17, source: `{"ip":"fe80::5","port":5}`, destination: `{"ip":"fe80::9","port":4444}`,
			how: `{"direction_id":0,"protocol_name":"udp","protocol_num":17,"protocol_ver_id":6}`},
		{name: "a protocol with no name", peer: "10.0.0.9:4444", local: "10.0.0.5:5", remote: "10.0.0.9:4444",
			protocol: 99, source: `{"ip":"10.0.0.5","port":5}`, destination: `{"ip":"10.0.0.9","port":4444}`,
			how: `{"direction_id":0,"protocol_num":99,"protocol_ver_id":4}`},
		// Its number is one of Linux, and not one of IP.
		{name: "multipath TCP", peer: "10.0.0.9:4444", local: "10.0.0.5:5", remote: "10.0.0.9:4444",
			protocol: 262, source: `{"ip":"10.0.0.5","port":5}`, destination: `{"ip":"10.0.0.9","port":4444}`,
			how: `{"direction_id":0,"protocol_name":"mptcp","protocol_ver_id":4}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			s := domain.Descriptor{Sock: domain.Socket{
				Family: domain.AFInet, Type: 1, Protocol: tt.protocol, State: 1,
				Local: netip.MustParseAddrPort(tt.local), Remote: netip.MustParseAddrPort(tt.remote),
			}}
			a.Process.Stdio = [domain.StdioFDs]domain.Descriptor{s, s, s}
			if tt.peer != "" {
				a.Peer = netip.MustParseAddrPort(tt.peer)
			}
			got := written(t, origin(), a)
			expect(t, got, map[string]string{
				"evidences.0.src_endpoint": tt.source, "evidences.0.dst_endpoint": tt.destination,
				"evidences.0.connection_info": tt.how,
			})
			if problems := broken(t, got); len(problems) != 0 {
				t.Errorf("against the schema: %v", problems)
			}
		})
	}
}

// A replay knows neither the machine nor the run. The ids are then unique only
// within the recording, and the schema does not allow a device with no name.
func TestTheIDsWithoutBootAndRun(t *testing.T) {
	expect(t, written(t, Origin{Version: "1.2.3"}, directShell()), map[string]string{
		"metadata.uid":                     "null",
		"metadata.sequence":                "1",
		"finding_info.uid":                 `"incident-1"`,
		"device":                           "null",
		"metadata.profiles":                `["host","datetime"]`,
		"actor.process.uid":                `"42-3540000000000"`,
		"evidences.0.process.uid":          `"42-3540000000000"`,
		"unmapped.incident.root_entity_id": `"42-3540000000000"`,
	})
	expect(t, written(t, Origin{BootID: "b"}, directShell()), map[string]string{
		"device": "null", "evidences.0.process.uid": `"b-42-3540000000000"`,
	})
	expect(t, written(t, Origin{Hostname: "web-01"}, directShell()), map[string]string{
		"device": `{"hostname":"web-01","type":"Unknown","type_id":0}`,
	})
}

func TestTheStartOfAProcessComesFromTheTwoClocks(t *testing.T) {
	for name, tt := range map[string]struct {
		start        uint64
		number, text string
	}{
		"a minute before":           {start: uint64(uptime - time.Minute), number: "1767322985000", text: `"2026-01-02T03:03:05.000006789Z"`},
		"at the event":              {start: uint64(uptime), number: "1767323045000", text: `"2026-01-02T03:04:05.000006789Z"`},
		"not known":                 {start: 0, number: "null", text: "null"},
		"after the event, by a bug": {start: uint64(uptime + time.Second), number: "null", text: "null"},
	} {
		t.Run(name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			a.Process.Key.StartNs = tt.start
			expect(t, written(t, origin(), a), map[string]string{
				"evidences.0.process.created_time": tt.number, "evidences.0.process.created_time_dt": tt.text,
			})
		})
	}
}

func TestTheParentIsNamedOnlyWhenTheLineageHasIt(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Lineage = a.Lineage[:1]
	expect(t, written(t, Origin{}, a), map[string]string{
		"evidences.0.process.parent_process": `{"pid":7,"uid":"7-3540000000000"}`,
		"evidences.0.process.ancestry":       "null",
	})
	a.Process.Parent = domain.ProcKey{}
	expect(t, written(t, Origin{}, a), map[string]string{"evidences.0.process.parent_process": "null"})
}

func TestTheFileOfTheLayerIsSaidForWhatIsOnAnOverlay(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Lineage[0].ExeLayer = domain.FileID{Dev: 3, Ino: 4711}
	a.Lineage[2].ExeLayer = domain.FileID{Dev: 3, Ino: 4712}
	expect(t, written(t, Origin{}, a), map[string]string{
		"unmapped.lineage": `[{"entity_id":"42-3540000000000","layer_inode":"4711"},{"entity_id":"1-0","layer_inode":"4712"}]`,
	})
	expect(t, written(t, Origin{}, subject(detect.DirectShell)), map[string]string{"unmapped.lineage": "null"})
}

func TestWhichPathIsThatOfTheProgram(t *testing.T) {
	tests := []struct {
		name            string
		filename, image string
		truncated       bool
		want            string
	}{
		{name: "the path that was executed", filename: "/usr/bin/bash", image: "/usr/bin/other",
			want: `{"name":"bash","path":"/usr/bin/bash","type_id":1}`},
		{name: "a relative path is not one", filename: "./bash", image: "/usr/bin/bash", want: "null"},
		{name: "nor one that did not fit", filename: "/usr/bin/bash", truncated: true, want: "null"},
		{name: "the image of what was there before the sensor", image: "/usr/sbin/sshd",
			want: `{"name":"sshd","path":"/usr/sbin/sshd","type_id":1}`},
		{name: "nothing known", want: "null"},
		{name: "the end of a path that is too long", image: "/" + strings.Repeat("d/", 300) + "x",
			want: `{"name":"x","path":".../` + strings.Repeat("/d", 255) + `/x","type_id":1}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			a.Filename, a.ExePath, a.FilenameTruncated = tt.filename, tt.image, tt.truncated
			got := written(t, Origin{}, a)
			expect(t, got, map[string]string{"evidences.0.process.file": tt.want})
			if problems := broken(t, got); len(problems) != 0 {
				t.Errorf("against the schema: %v", problems)
			}
		})
	}
}

func TestWhatDidNotFitIsSaid(t *testing.T) {
	expect(t, written(t, origin(), truncated()), map[string]string{
		"unmapped.file_truncated": "true", "unmapped.args_truncated": "true",
		"evidences.0.process.cmd_line": `"bash -i"`, "unmapped.args": `["bash","-i"]`,
	})
	expect(t, written(t, origin(), directShell()), map[string]string{
		"unmapped.file_truncated": "null", "unmapped.args_truncated": "null",
	})
}

// Who it was is the actor, and who it is now is the user of the process. In a
// change of credentials they are the real user from before and the effective
// one from after.
func TestTheUsersOfAnAlertAboutCredentials(t *testing.T) {
	expect(t, written(t, origin(), directShell()), map[string]string{
		"actor.user.uid": `"1000"`, "evidences.0.process.user.uid": `"1001"`,
	})
	a := unearnedPrivilege()
	a.Creds.Old.UID, a.Creds.Old.EUID, a.Creds.New.UID, a.Creds.New.EUID = 1000, 1001, 1002, 0
	expect(t, written(t, origin(), a), map[string]string{
		"actor.user.uid": `"1000"`, "evidences.0.process.user.uid": `"0"`,
		"unmapped.credentials.old.uid.effective": "1001", "unmapped.credentials.new.uid.real": "1002",
	})
}

// The schema asks for an empty command line when it is not known.
func TestNoArgumentsWriteAnEmptyCommandLine(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Args = nil
	expect(t, written(t, origin(), a), map[string]string{
		"evidences.0.process.cmd_line": `""`, "unmapped.args": "null", "actor.process.cmd_line": "null",
	})
}

func TestWhichFileAnAlertIsAbout(t *testing.T) {
	expect(t, written(t, origin(), foreignCode()), map[string]string{
		"evidences.0.file":   `{"name":"evil.so","owner":{"uid":"1000"},"path":"/tmp/evil.so","type_id":1,"uid":"900"}`,
		"unmapped.file_gid":  `"1001"`,
		"unmapped.file_mode": `"0755"`,
	})
	expect(t, written(t, origin(), untrustedProgram()), map[string]string{
		"evidences.0.file":   `{"name":"rootbash","owner":{"uid":"1000"},"path":"/tmp/rootbash","type_id":1,"uid":"500"}`,
		"unmapped.file_gid":  `"1000"`,
		"unmapped.file_mode": `"4755"`,
		"unmapped.program":   `"/tmp/rootbash"`,
	})
	// The program of another rule about credentials is not what the alert is
	// about.
	other := untrustedProgram()
	other.Rule = detect.UnearnedPrivilege
	expect(t, written(t, origin(), other), map[string]string{
		"evidences.0.file": "null", "unmapped.file_gid": "null", "unmapped.file_mode": "null", "unmapped.program": `"/tmp/rootbash"`,
	})
	// A helper that somebody other than root controls comes with its file.
	helper := unexpectedHelper()
	helper.Code = code()
	expect(t, written(t, origin(), helper), map[string]string{
		"evidences.0.file.path": `"/tmp/evil.so"`, "unmapped.started_by_kernel": "true",
	})
	expect(t, written(t, origin(), unexpectedHelper()), map[string]string{
		"evidences.0.file": "null", "unmapped.started_by_kernel": "true",
	})
	// A path whose beginning is missing, and one that is not known: the schema
	// does not allow a file without a name.
	cut := foreignCode()
	cut.Code.Path, cut.Code.PathTruncated = "lib/evil.so", true
	expect(t, written(t, origin(), cut), map[string]string{
		"evidences.0.file.path": `".../lib/evil.so"`, "evidences.0.file.name": `"evil.so"`,
	})
	cut.Code.Path, cut.Code.PathTruncated = "", false
	expect(t, written(t, origin(), cut), map[string]string{
		"evidences.0.file": `{"name":"","owner":{"uid":"1000"},"type_id":1,"uid":"900"}`,
	})
}

func TestTheProgramThatChangedTheCredentials(t *testing.T) {
	a := untrustedProgram()
	a.Creds.ProgramPath, a.Creds.ProgramPathTruncated = "tmp/rootbash", true
	expect(t, written(t, origin(), a), map[string]string{"unmapped.program": `".../tmp/rootbash"`})
	a.Creds.ProgramUnknown = true
	expect(t, written(t, origin(), a), map[string]string{"unmapped.program": "null"})
	expect(t, written(t, origin(), unearnedPrivilege()), map[string]string{"unmapped.program": "null"})
}

func TestTheChangeOfCredentials(t *testing.T) {
	expect(t, written(t, origin(), tamperedCredentials()), map[string]string{
		"unmapped.credentials": `{"found":true,"gained":["cap_setuid","cap_sys_admin"],` +
			`"new":{"effective_capabilities":["cap_setuid","cap_sys_admin"],"gid":{"effective":0,"filesystem":0,"real":0,"saved":0},` +
			`"permitted_capabilities":["cap_setuid","cap_sys_admin"],"uid":{"effective":0,"filesystem":0,"real":0,"saved":0},` +
			`"user_namespace":4026531837,"user_namespace_depth":0},` +
			`"old":{"effective_capabilities":[],"gid":{"effective":1000,"filesystem":1000,"real":1000,"saved":1000},` +
			`"permitted_capabilities":[],"uid":{"effective":1000,"filesystem":1000,"real":1000,"saved":1000},` +
			`"user_namespace":0,"user_namespace_depth":0},"written_over":true}`,
		"unmapped.incident.rules": `["P1","P2"]`,
		"activity_id":             "2",
	})
}

// The schema wants the name of a technique and its tactic next to the id, and
// a rule has the id only. A rule with a technique that the table does not have
// would be written without them.
func TestEveryTechniqueOfEveryRuleHasItsNameAndItsTactic(t *testing.T) {
	want := map[detect.Rule]string{
		detect.DirectShell:         `[{"sub_technique":{"name":"Unix Shell","uid":"T1059.004"},"tactic":{"name":"Execution","uid":"TA0002"},"technique":{"name":"Command and Scripting Interpreter","uid":"T1059"}}]`,
		detect.RelayedShell:        `[{"sub_technique":{"name":"Unix Shell","uid":"T1059.004"},"tactic":{"name":"Execution","uid":"TA0002"},"technique":{"name":"Command and Scripting Interpreter","uid":"T1059"}}]`,
		detect.UnearnedPrivilege:   `[{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Exploitation for Privilege Escalation","uid":"T1068"}}]`,
		detect.TamperedCredentials: `[{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Exploitation for Privilege Escalation","uid":"T1068"}}]`,
		detect.ForeignCode: `[{"sub_technique":{"name":"Setuid and Setgid","uid":"T1548.001"},"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Abuse Elevation Control Mechanism","uid":"T1548"}},` +
			`{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Hijack Execution Flow","uid":"T1574"}}]`,
		detect.UntrustedProgram: `[{"sub_technique":{"name":"Setuid and Setgid","uid":"T1548.001"},"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Abuse Elevation Control Mechanism","uid":"T1548"}},` +
			`{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Exploitation for Privilege Escalation","uid":"T1068"}}]`,
		detect.UnexpectedHelper: `[{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Exploitation for Privilege Escalation","uid":"T1068"}},` +
			`{"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Escape to Host","uid":"T1611"}}]`,
		detect.NamelessProgram: `[{"tactic":{"name":"Stealth","uid":"TA0005"},"technique":{"name":"Reflective Code Loading","uid":"T1620"}},` +
			`{"sub_technique":{"name":"File Deletion","uid":"T1070.004"},"tactic":{"name":"Stealth","uid":"TA0005"},"technique":{"name":"Indicator Removal","uid":"T1070"}}]`,
		detect.ForeignModule: `[{"sub_technique":{"name":"Kernel Modules and Extensions","uid":"T1547.006"},"tactic":{"name":"Persistence","uid":"TA0003"},"technique":{"name":"Boot or Logon Autostart Execution","uid":"T1547"}},` +
			`{"tactic":{"name":"Stealth","uid":"TA0005"},"technique":{"name":"Rootkit","uid":"T1014"}}]`,
		detect.KernelProgram: `[{"tactic":{"name":"Stealth","uid":"TA0005"},"technique":{"name":"Rootkit","uid":"T1014"}}]`,
		detect.AccountChange: `[{"sub_technique":{"name":"Local Account","uid":"T1136.001"},"tactic":{"name":"Persistence","uid":"TA0003"},"technique":{"name":"Create Account","uid":"T1136"}},` +
			`{"tactic":{"name":"Persistence","uid":"TA0003"},"technique":{"name":"Account Manipulation","uid":"T1098"}},` +
			`{"sub_technique":{"name":"Sudo and Sudo Caching","uid":"T1548.003"},"tactic":{"name":"Privilege Escalation","uid":"TA0004"},"technique":{"name":"Abuse Elevation Control Mechanism","uid":"T1548"}}]`,
	}
	for _, a := range everyRule() {
		for _, id := range a.Rule.Info().Techniques {
			whole, _, _ := strings.Cut(id, ".")
			if techniques[id].name == "" || techniques[id].tactic == nil || techniques[whole].name == "" {
				t.Errorf("%s: the table has no name or no tactic for %s", a.Rule, id)
			}
		}
		expect(t, written(t, origin(), a), map[string]string{"finding_info.attacks": want[a.Rule]})
	}
	if len(want) != len(everyRule()) {
		t.Errorf("%d rules are checked and there are %d", len(want), len(everyRule()))
	}
}

func TestAProgramWithNoNameIsWrittenWithTheProgramThatAsked(t *testing.T) {
	expect(t, written(t, origin(), namelessProgram()), map[string]string{
		"finding_info.analytic.uid": `"X1"`,
		"unmapped.image":            `"memfd:kworker"`,
		"unmapped.asked_by":         `{"executable":"/usr/bin/python3","inode":"700","layer_inode":"710","name":"python3.14"}`,
	})
	// A finding about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"unmapped.asked_by": "null"})
}

func TestATechniqueThatTheTableDoesNotHaveIsWrittenWithItsID(t *testing.T) {
	if got := compact(t, attacksOf([]string{"T9999.001", "T9998"})); got != `[{"technique":{"uid":"T9999"},"sub_technique":{"uid":"T9999.001"}},{"technique":{"uid":"T9998"}}]` {
		t.Errorf("attacks = %s", got)
	}
}

func TestARuleWithoutANameIsCalledByItsID(t *testing.T) {
	got := written(t, origin(), subject(detect.Rule("X9")))
	expect(t, got, map[string]string{
		"message":               `"X9: bash (pid 42): first reason; second reason"`,
		"finding_info.title":    `"X9: bash (pid 42)"`,
		"finding_info.analytic": `{"type":"Rule","type_id":1,"uid":"X9"}`,
		"finding_info.attacks":  "null",
	})
	if problems := broken(t, got); len(problems) != 0 {
		t.Errorf("against the schema: %v", problems)
	}
}

// A loss is an error of the sensor itself, and the schema has a class for
// that.
func TestALossIsAnErrorOfTheApplicationAndSaysHowManyOfEachKind(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf, origin()).Emit(lossEv()); err != nil {
		t.Fatal(err)
	}
	expect(t, valid(t, buf.Bytes()), map[string]string{
		"class_uid":     "6008",
		"class_name":    `"Application Error"`,
		"category_uid":  "6",
		"category_name": `"Application Activity"`,
		"activity_id":   "1",
		"activity_name": `"General Error"`,
		"type_uid":      "600801",
		"type_name":     `"Application Error: General Error"`,
		"severity_id":   "3",
		"severity":      `"Medium"`,
		"time":          "1767323045000",
		"time_dt":       `"2026-01-02T03:04:05.000006789Z"`,
		"message":       `"the sensor lost 11 event(s)"`,
		"metadata":      `{"product":{"name":"shellwatch","vendor_name":"shellwatch","version":"1.2.3"},"profiles":["host","datetime"],"sequence":1,"uid":"RUN42-1","version":"1.10.0"}`,
		"device":        `{"boot_uid":"` + boot + `","hostname":"web-01","type":"Unknown","type_id":0}`,
		"unmapped":      `{"lost":[{"count":1,"kind":"exec"},{"count":3,"kind":"fork"},{"count":5,"kind":"exit"},{"count":2,"kind":"code"}]}`,
		// What is of a finding only.
		"finding_info": "null", "status_id": "null", "is_alert": "null", "actor": "null", "evidences": "null",
	})

	// In a replay it names no machine, and so it does not use that profile.
	buf.Reset()
	if err := NewWriter(&buf, Origin{}).Emit(lossEv()); err != nil {
		t.Fatal(err)
	}
	expect(t, valid(t, buf.Bytes()), map[string]string{"device": "null", "metadata.profiles": `["datetime"]`, "metadata.uid": "null"})
}

func TestTheSequenceCountsAlertsAndLossesTogether(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	if err := errors.Join(w.Alert(directShell()), w.Emit(lossEv()), w.Alert(relayedShell())); err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(buf.Bytes(), []byte("\n"))
	if len(lines) != 4 {
		t.Fatalf("%d lines, want 3: %s", len(lines)-1, buf.Bytes())
	}
	for i, line := range lines[:3] {
		expect(t, valid(t, line), map[string]string{
			"metadata.sequence": itoa(i + 1), "metadata.uid": `"RUN42-` + itoa(i+1) + `"`,
		})
	}
}

func TestOnlyLossesAreWrittenAmongTheEvents(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	for k := domain.Kind(1); k < 64; k++ {
		if k == domain.KindLoss {
			continue
		}
		if err := w.Emit(domain.Event{Kind: k, Time: happened}); err != nil {
			t.Fatal(err)
		}
	}
	// A loss that says nothing is not one.
	if err := w.Emit(domain.Event{Kind: domain.KindLoss, Time: happened}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("written: %s", buf.Bytes())
	}
}

// failing is somewhere that cannot be written to.
type failing struct{ err error }

// Write fails.
func (f failing) Write([]byte) (int, error) { return 0, f.err }

func TestAWriteErrorIsReturned(t *testing.T) {
	broken := errors.New("pipe closed")
	w := NewWriter(failing{err: broken}, origin())
	if err := w.Alert(directShell()); !errors.Is(err, broken) {
		t.Errorf("Alert: %v", err)
	}
	if err := w.Emit(lossEv()); !errors.Is(err, broken) {
		t.Errorf("Emit: %v", err)
	}
}

// filled returns an alert with a string in every place that the watched system
// or the machine chooses.
func filled(s string) detect.Alert {
	a := relayedShell()
	a.Process.Comm, a.Filename, a.ExeName, a.ExePath = s, s, s, s
	a.Args, a.Reasons, a.Cgroup, a.Container = []string{s, s}, []string{s}, s, s
	a.Lineage[0].Comm, a.Lineage[1].Comm, a.Lineage[1].ExePath = s, s, s
	a.Relays[0].Comm, a.Relays[0].ExePath = s, s
	a.Code = &domain.Code{Path: s}
	a.Pod = proctable.Pod{UID: s, Namespace: s, Name: s, Container: s}
	return a
}

// hostile holds what a terminal would act on.
const hostile = "a\x00\n\r\x1b[2J\x7f\"\\\u009b\u202e\u2028\U0001f600\xff\xfe<&>"

func TestHostileStringsLeaveALineOfPrintableASCII(t *testing.T) {
	got := written(t, Origin{Hostname: hostile}, filled(hostile))
	// What is not text is replaced; the rest is read back as it was.
	const read = "a\x00\n\r\x1b[2J\x7f\"\\\u009b\u202e\u2028\U0001f600\ufffd<&>"
	for _, name := range []string{
		"actor.process.name", "evidences.0.process.name", "evidences.0.process.parent_process.name",
		"evidences.0.process.ancestry.0.name", "evidences.0.process.ancestry.0.path", "evidences.0.file.path",
		"evidences.0.container.uid", "evidences.1.process.name", "evidences.1.process.path", "finding_info.desc",
		"unmapped.file", "unmapped.image", "unmapped.cgroup", "unmapped.args.0", "unmapped.reasons.0", "device.hostname",
		"evidences.0.container.name", "evidences.0.container.pod_uuid", "unmapped.orchestrator.namespace",
		"unmapped.orchestrator.resource.name",
	} {
		if value := at(got, name); value != read {
			t.Errorf("%s = %q, want %q", name, value, read)
		}
	}
	if problems := broken(t, got); len(problems) != 0 {
		t.Errorf("against the schema: %v", problems)
	}
}

// upTo returns s repeated until it is as long as the kernel programs let such
// a string be, or as long as it is when it is not repeated.
func upTo(s string, times uint8, limit int) string {
	s = strings.Repeat(s, int(times)+1)
	return s[:min(len(s), limit)]
}

func FuzzAlert(f *testing.F) {
	for _, s := range []string{"", "bash", "/usr/bin/bash", hostile, "\ud7ff\xed\xa0\x80", "\x1b"} {
		f.Add(s, s, s, uint8(0), uint8(2))
		f.Add(s, s, s, uint8(255), uint8(64))
	}
	f.Fuzz(func(t *testing.T, one, two, three string, times, ancestors uint8) {
		// The lengths are those of the records of the kernel programs.
		comm, name, long, args := upTo(two, times, 15), upTo(one, times, 63), upTo(three, times, 255), upTo(one, times, 511)
		a := filled(long)
		a.Process.Comm, a.ExeName = comm, name
		a.Args = []string{args, two, three}
		a.Reasons = []string{name}
		a.Lineage = nil
		for i := range ancestors % 65 {
			a.Lineage = append(a.Lineage, detect.Ancestor{Key: key(1000 + uint32(i)), Comm: comm, ExePath: long})
		}
		var buf bytes.Buffer
		if err := NewWriter(&buf, Origin{Hostname: name}).Alert(a); err != nil {
			t.Fatalf("Alert: %v", err)
		}
		valid(t, buf.Bytes())
		if buf.Len() >= journalLine {
			t.Fatalf("the line has %d bytes", buf.Len())
		}
	})
}

func TestAModuleIsWrittenWithItsFileAndWhatTheKernelHoldsAgainstIt(t *testing.T) {
	expect(t, written(t, origin(), foreignModule()), map[string]string{
		"finding_info.analytic.uid": `"K1"`,
		"unmapped.module":           `{"from":"file","kernel_release":"6.12.0","name":"diamorphine","signature":"none","taints":["out-of-tree","unsigned"]}`,
		"unmapped.bpf_program":      "null",
	})
	// A finding about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"unmapped.module": "null", "unmapped.bpf_program": "null"})
}

func TestABPFProgramIsWrittenWithItsTypeAndWhatItIsFor(t *testing.T) {
	expect(t, written(t, origin(), kernelProgram()), map[string]string{
		"finding_info.analytic.uid": `"K2"`,
		"unmapped.bpf_program":      `{"attach_to":"filldir64","id":61,"instructions":212,"name":"hide_entries","type":"tracing"}`,
		"unmapped.module":           "null",
	})
}

func TestAChangeToTheAccountsIsWrittenWithTheFileAndHowItWasChanged(t *testing.T) {
	expect(t, written(t, origin(), accountChange()), map[string]string{
		"finding_info.analytic.uid": `"A1"`,
		"unmapped.account":          `{"how":"opened","path":"/etc/passwd","write_only":true}`,
		"unmapped.module":           "null",
	})
	// A finding about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"unmapped.account": "null"})
}
