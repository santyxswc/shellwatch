/*
 * @file writer_test.go
 * @brief Tests and fuzz target of what the writer puts in each field of an alert and of a loss.
 * @author Santiago Caicedo
 */

package ecs

import (
	"bytes"
	"cmp"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

func TestTheFieldsOfADirectShell(t *testing.T) {
	const boot = "0b5c1f9e-1111-2222-3333-444455556666"
	expect(t, written(t, origin(), directShell()), map[string]string{
		"@timestamp":                  `"2026-01-02T03:04:05.000006789Z"`,
		"message":                     `"direct-shell: bash (pid 42): first reason; second reason"`,
		"ecs.version":                 `"9.6.0"`,
		"event.kind":                  `"alert"`,
		"event.category":              `["intrusion_detection","process"]`,
		"event.type":                  `["info"]`,
		"event.dataset":               `"shellwatch.alert"`,
		"event.module":                `"shellwatch"`,
		"event.action":                `"incident-opened"`,
		"event.code":                  `"R1"`,
		"event.severity":              "99",
		"event.reason":                `"first reason; second reason"`,
		"event.id":                    `"RUN42-1"`,
		"event.sequence":              "1",
		"agent":                       `{"ephemeral_id":"RUN42","type":"shellwatch","version":"1.2.3"}`,
		"host":                        `{"boot":{"id":"` + boot + `"},"hostname":"web-01"}`,
		"rule.id":                     `"R1"`,
		"rule.name":                   `"direct-shell"`,
		"rule.ruleset":                `"shellwatch"`,
		"process.pid":                 "42",
		"process.entity_id":           `"` + boot + `-42-3540000000000"`,
		"process.name":                `"bash"`,
		"process.executable":          `"/usr/bin/bash"`,
		"process.args":                `["bash","-i"]`,
		"process.args_count":          "2",
		"process.command_line":        `"bash -i"`,
		"process.start":               `"2026-01-02T03:03:05.000006789Z"`,
		"process.user.id":             `"1001"`,
		"process.real_user.id":        `"1000"`,
		"user":                        `{"effective":{"id":"1001"},"id":"1000"}`,
		"process.parent.pid":          "7",
		"process.parent.entity_id":    `"` + boot + `-7-3540000000000"`,
		"process.parent.name":         `"sshd"`,
		"process.parent.executable":   `"/usr/sbin/sshd"`,
		"source":                      `{"ip":"10.0.0.5","port":40000}`,
		"destination":                 `{"ip":"10.0.0.9","port":4444}`,
		"network":                     `{"transport":"tcp","type":"ipv4"}`,
		"container.id":                `"3f2a9c1d3f2a"`,
		"file":                        "null",
		"shellwatch.severity":         `"critical"`,
		"shellwatch.trigger":          `"exec"`,
		"shellwatch.file":             `"/usr/bin/bash"`,
		"shellwatch.image":            `"bash"`,
		"shellwatch.cgroup":           `"/system.slice/ssh.service"`,
		"shellwatch.stdio":            `["socket","socket","closed"]`,
		"shellwatch.reasons":          `["first reason","second reason"]`,
		"shellwatch.lineage_complete": "true",
		"shellwatch.incident": `{"change":"opened","id":1,"root_entity_id":"` + boot + `-42-3540000000000",` +
			`"rules":["R1"],"signals":1}`,
		"shellwatch.started_by_kernel": "null",
		"shellwatch.credentials":       "null",
	})
}

func TestAProgramWithNoNameIsWrittenWithTheProgramThatAsked(t *testing.T) {
	expect(t, written(t, origin(), namelessProgram()), map[string]string{
		"rule.id":                          `"X1"`,
		"rule.name":                        `"nameless-program"`,
		"threat.technique.id":              `["T1620","T1070"]`,
		"threat.technique.subtechnique.id": `["T1070.004"]`,
		"process.executable":               `"/proc/self/fd/3"`,
		"shellwatch.file":                  `"/proc/self/fd/3"`,
		"shellwatch.image":                 `"memfd:kworker"`,
		"shellwatch.asked_by":              `{"executable":"/usr/bin/python3","inode":"700","layer_inode":"710","name":"python3.14"}`,
	})
	// An alert about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"shellwatch.asked_by": "null"})
}

func TestAnExecutionThatWasRefusedIsSaidToBeDenied(t *testing.T) {
	expect(t, written(t, origin(), refusedShell()), map[string]string{
		"event.type":          `["denied"]`,
		"event.action":        `"incident-opened"`,
		"event.category":      `["intrusion_detection","process"]`,
		"process.name":        `"nc"`,
		"process.executable":  `"/usr/bin/nc.openbsd"`,
		"file":                `{"gid":"0","inode":"700","mode":"0755","path":"/bin/sh","uid":"0"}`,
		"shellwatch.trigger":  `"refused"`,
		"shellwatch.refused":  `{"by_asker":false,"by_file":true,"file":"/bin/sh","image":"dash"}`,
		"shellwatch.incident": `{"change":"opened","id":1,"refusals":1,"root_entity_id":"0b5c1f9e-1111-2222-3333-444455556666-42-3540000000000","rules":["R1"],"signals":1}`,
	})

	// A refusal in an incident that was open has an action of its own.
	later := refusedShell()
	later.Change, later.Refused.ByFile, later.Refused.ByAsker = detect.Refused, false, true
	// What the process gave is written as it gave it, and is not the path of a
	// file when it does not say where it starts.
	later.Refused.Filename, later.Refused.FilenameTruncated = "./id", false
	expect(t, written(t, origin(), later), map[string]string{
		"event.type":         `["denied"]`,
		"event.action":       `"incident-refused"`,
		"file":               `{"gid":"0","inode":"700","mode":"0755","uid":"0"}`,
		"shellwatch.refused": `{"by_asker":true,"by_file":false,"file":"./id","image":"dash"}`,
	})

	cut := refusedShell()
	cut.Refused.FilenameTruncated = true
	expect(t, written(t, origin(), cut), map[string]string{
		"file":               `{"gid":"0","inode":"700","mode":"0755","uid":"0"}`,
		"shellwatch.refused": `{"by_asker":false,"by_file":true,"file":"/bin/sh","file_truncated":true,"image":"dash"}`,
	})

	// An alert that refused nothing says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"shellwatch.refused": "null", "event.type": `["info"]`})
}

func TestTheSeveritiesHaveTheNumbersOfElastic(t *testing.T) {
	for severity, want := range map[detect.Severity]string{
		detect.SeverityLow: "21", detect.SeverityMedium: "47", detect.SeverityHigh: "73", detect.SeverityCritical: "99",
	} {
		a := subject(detect.DirectShell)
		a.Severity = severity
		expect(t, written(t, origin(), a), map[string]string{
			"event.severity": want, "shellwatch.severity": `"` + severity.String() + `"`,
		})
	}
}

func TestTheRelaysAreWrittenWithTheirConnections(t *testing.T) {
	a := relayedShell()
	got := written(t, Origin{}, a)
	expect(t, got, map[string]string{
		"source":      `{"ip":"10.0.0.5","port":40002}`,
		"destination": `{"ip":"192.0.2.1","port":9001}`,
		"network":     `{"transport":"tcp","type":"ipv4"}`,
		"shellwatch.relays": `[{"destination":{"ip":"192.0.2.1","port":9001},"entity_id":"50-3540000000000",` +
			`"executable":"/usr/bin/nc.openbsd","input":true,"input_via_entity_id":"51-3540000000000","name":"nc",` +
			`"output":true,"output_via_entity_id":"52-3540000000000","pid":50,` +
			`"source":{"ip":"10.0.0.5","port":40002}}]`,
	})

	// A relay that listens has no other end, and one with a socket of the
	// machine has no address at all.
	a.Relays = []detect.Relay{
		{Key: key(50), Socket: domain.Socket{Family: domain.AFInet, Local: netip.MustParseAddrPort("0.0.0.0:80")}},
		{Key: key(53)},
	}
	expect(t, written(t, Origin{}, a), map[string]string{
		"shellwatch.relays": `[{"entity_id":"50-3540000000000","input":false,"output":false,"pid":50,` +
			`"source":{"ip":"0.0.0.0","port":80}},{"entity_id":"53-3540000000000","input":false,"output":false,"pid":53}]`,
		"source": "null",
	})
}

func TestTheEndsOfTheConnection(t *testing.T) {
	tests := []struct {
		name                         string
		peer                         string
		local, remote                string // the socket, when there is one
		protocol                     uint16
		source, destination, network string
	}{
		{name: "no peer", local: "10.0.0.5:1", remote: "10.0.0.9:2", protocol: 6,
			source: "null", destination: "null", network: "null"},
		{name: "a peer with no socket to match", peer: "10.0.0.9:4444", local: "10.0.0.5:1", remote: "10.0.0.9:2",
			protocol: 6, source: "null", destination: `{"ip":"10.0.0.9","port":4444}`, network: `{"type":"ipv4"}`},
		{name: "IPv4 mapped into IPv6", peer: "[::ffff:10.0.0.9]:4444", local: "[::ffff:10.0.0.5]:5",
			remote: "[::ffff:10.0.0.9]:4444", protocol: 6, source: `{"ip":"10.0.0.5","port":5}`,
			destination: `{"ip":"10.0.0.9","port":4444}`, network: `{"transport":"tcp","type":"ipv4"}`},
		{name: "IPv6 with a zone", peer: "[fe80::9%eth0]:4444", local: "[fe80::5%eth0]:5", remote: "[fe80::9%eth0]:4444",
			protocol: 17, source: `{"ip":"fe80::5","port":5}`, destination: `{"ip":"fe80::9","port":4444}`,
			network: `{"transport":"udp","type":"ipv6"}`},
		{name: "a protocol with no name", peer: "10.0.0.9:4444", local: "10.0.0.5:5", remote: "10.0.0.9:4444",
			protocol: 99, source: `{"ip":"10.0.0.5","port":5}`, destination: `{"ip":"10.0.0.9","port":4444}`,
			network: `{"type":"ipv4"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			s := socket(cmp.Or(tt.local, "10.0.0.5:1"), cmp.Or(tt.remote, "10.0.0.9:2"))
			s.Sock.Protocol = tt.protocol
			a.Process.Stdio[1] = s
			if tt.peer != "" {
				a.Peer = netip.MustParseAddrPort(tt.peer)
			}
			expect(t, written(t, origin(), a), map[string]string{
				"source": tt.source, "destination": tt.destination, "network": tt.network,
			})
		})
	}
}

func TestEntityAndEventIDsWithoutBootAndRun(t *testing.T) {
	expect(t, written(t, Origin{Version: "1"}, directShell()), map[string]string{
		"process.entity_id":                  `"42-3540000000000"`,
		"process.parent.entity_id":           `"7-3540000000000"`,
		"shellwatch.incident.root_entity_id": `"42-3540000000000"`,
		"event.id":                           "null",
		"event.sequence":                     "1",
		"agent":                              `{"type":"shellwatch","version":"1"}`,
		"host":                               "null",
	})
	expect(t, written(t, Origin{Hostname: "web-01"}, directShell()), map[string]string{"host": `{"hostname":"web-01"}`})
	expect(t, written(t, Origin{BootID: "b"}, directShell()), map[string]string{
		"host": `{"boot":{"id":"b"}}`, "process.entity_id": `"b-42-3540000000000"`,
	})
}

func TestTheStartOfAProcessComesFromTheTwoClocks(t *testing.T) {
	for name, tt := range map[string]struct {
		start uint64
		want  string
	}{
		"before the event":   {start: uint64(uptime - time.Second), want: `"2026-01-02T03:04:04.000006789Z"`},
		"at the event":       {start: uint64(uptime), want: `"2026-01-02T03:04:05.000006789Z"`},
		"not known":          {start: 0, want: "null"},
		"after the event":    {start: uint64(uptime) + 1, want: "null"},
		"as the machine did": {start: 1, want: `"2026-01-02T02:04:05.00000679Z"`},
	} {
		t.Run(name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			a.Process.Key.StartNs = tt.start
			expect(t, written(t, origin(), a), map[string]string{"process.start": tt.want})
		})
	}
}

func TestTheParentIsNamedOnlyWhenTheLineageHasIt(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Lineage = a.Lineage[:1]
	expect(t, written(t, Origin{}, a), map[string]string{
		"process.parent": `{"entity_id":"7-3540000000000","pid":7}`,
	})
	a = subject(detect.DirectShell)
	a.Lineage[1].Key = key(8)
	expect(t, written(t, Origin{}, a), map[string]string{"process.parent.name": "null"})
	a.Process.Parent = domain.ProcKey{}
	expect(t, written(t, Origin{}, a), map[string]string{"process.parent": "null"})
}

func TestTheFileOfTheLayerIsSaidForWhatIsOnAnOverlay(t *testing.T) {
	a := subject(detect.RelayedShell)
	a.Lineage = a.Lineage[:2]
	a.Lineage[1].ExeLayer = domain.FileID{Dev: 11, Ino: 910}
	a.Relays = []detect.Relay{{Key: key(7), Comm: "sshd", ExeLayer: domain.FileID{Dev: 11, Ino: 911}, Input: true}}
	expect(t, written(t, Origin{}, a), map[string]string{
		"shellwatch.lineage": `[{"entity_id":"42-3540000000000","name":"bash","pid":42},` +
			`{"entity_id":"7-3540000000000","executable":"/usr/sbin/sshd","layer_inode":"910","name":"sshd","pid":7}]`,
		"shellwatch.relays": `[{"entity_id":"7-3540000000000","input":true,"layer_inode":"911","name":"sshd","output":false,"pid":7}]`,
	})
}

func TestWhichPathIsThatOfTheExecutable(t *testing.T) {
	tests := []struct {
		name                     string
		filename, image, exePath string
		want                     string
	}{
		{name: "plain", filename: "/usr/bin/bash", image: "bash", exePath: "/other", want: `"/usr/bin/bash"`},
		{name: "a link", filename: "/bin/sh", image: "dash", exePath: "/usr/bin/dash", want: `"/bin/sh"`},
		{name: "a script", filename: "/tmp/job", image: "bash", want: `"/tmp/job"`},
		{name: "no name of the image", filename: "/usr/bin/bash", want: `"/usr/bin/bash"`},
		{name: "a relative path", filename: "./bash", image: "bash", want: "null"},
		{name: "nothing executed", image: "bash", exePath: "/usr/bin/bash", want: `"/usr/bin/bash"`},
		{name: "nothing known", want: "null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := subject(detect.DirectShell)
			a.Filename, a.ExeName, a.ExePath = tt.filename, tt.image, tt.exePath
			got := written(t, origin(), a)
			expect(t, got, map[string]string{"process.executable": tt.want})
			if tt.filename != "" {
				expect(t, got, map[string]string{"shellwatch.file": `"` + tt.filename + `"`})
			}
		})
	}
}

func TestWhatDidNotFitIsSaid(t *testing.T) {
	expect(t, written(t, origin(), truncated()), map[string]string{
		"shellwatch.file_truncated": "true",
		"shellwatch.args_truncated": "true",
		"shellwatch.file":           `"/usr/bin/bash"`,
		"process.executable":        "null",
		"process.args":              `["bash","-i"]`,
		"process.command_line":      `"bash -i"`,
		"process.args_count":        "null",
	})
	expect(t, written(t, origin(), directShell()), map[string]string{
		"shellwatch.file_truncated": "null", "shellwatch.args_truncated": "null",
	})
}

func TestTheUsersOfAnAlertAboutCredentials(t *testing.T) {
	for name, alert := range map[string]alertOf{
		"P1": unearnedPrivilege, "P2": tamperedCredentials, "P4": untrustedProgram,
	} {
		t.Run(name, func(t *testing.T) {
			a := alert()
			// Four users that are all different.
			a.Creds.Old.UID, a.Creds.Old.EUID = 1000, 1001
			a.Creds.New.UID, a.Creds.New.EUID = 2000, 2001
			expect(t, written(t, origin(), a), map[string]string{
				"process.real_user.id": `"2000"`,
				"process.user.id":      `"2001"`,
				"user":                 `{"effective":{"id":"2001"},"id":"1000"}`,
			})
		})
	}
}

func TestNoArgumentsWriteNoneOfTheirFields(t *testing.T) {
	a := subject(detect.DirectShell)
	a.Args = nil
	expect(t, written(t, origin(), a), map[string]string{
		"process.args": "null", "process.args_count": "null", "process.command_line": "null",
	})
}

// alertOf makes an alert.
type alertOf func() detect.Alert

// of returns the same alert, raised by another rule.
func (f alertOf) of(rule detect.Rule) alertOf {
	return func() detect.Alert {
		a := f()
		a.Rule = rule
		return a
	}
}

func TestWhichFileAnAlertIsAbout(t *testing.T) {
	codeWith := func(path string, truncated bool) func() detect.Alert {
		return func() detect.Alert {
			a := foreignCode()
			a.Code.Path, a.Code.PathTruncated = path, truncated
			return a
		}
	}
	programWith := func(change func(*domain.Creds)) alertOf {
		return func() detect.Alert {
			a := untrustedProgram()
			change(a.Creds)
			return a
		}
	}
	const owned = `"gid":"1001","inode":"900","mode":"0755",`
	const program = `"gid":"1000","inode":"500","mode":"4755",`
	tests := []struct {
		name  string
		alert func() detect.Alert
		want  string
	}{
		{name: "code", alert: foreignCode, want: `{` + owned + `"path":"/tmp/evil.so","uid":"1000"}`},
		{name: "code with a cut path", alert: codeWith("lib/evil.so", true),
			want: `{` + owned + `"path":".../lib/evil.so","uid":"1000"}`},
		{name: "code with no path", alert: codeWith("", false), want: `{` + owned + `"uid":"1000"}`},
		{name: "a program", alert: untrustedProgram, want: `{` + program + `"path":"/tmp/rootbash","uid":"1000"}`},
		{name: "a program with a cut path", alert: programWith(func(c *domain.Creds) { c.ProgramPathTruncated = true; c.ProgramPath = "a/b" }),
			want: `{` + program + `"path":".../a/b","uid":"1000"}`},
		{name: "P1 during an execution", alert: programWith(func(*domain.Creds) {}).of(detect.UnearnedPrivilege),
			want: "null"},
		{name: "P2 during an execution", alert: programWith(func(*domain.Creds) {}).of(detect.TamperedCredentials),
			want: "null"},
		{name: "a change outside an execution", alert: unearnedPrivilege, want: "null"},
		{name: "no file at all", alert: directShell, want: "null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expect(t, written(t, origin(), tt.alert()), map[string]string{"file": tt.want})
		})
	}
}

// TestTheProgramThatChangedTheCredentials checks that an alert names it whatever
// its rule is. In the middle of an execution nothing else in the alert does.
func TestTheProgramThatChangedTheCredentials(t *testing.T) {
	with := func(rule detect.Rule, change func(*domain.Creds)) detect.Alert {
		a := untrustedProgram()
		a.Rule = rule
		change(a.Creds)
		return a
	}
	tests := []struct {
		name  string
		alert detect.Alert
		want  string
	}{
		{"P1", with(detect.UnearnedPrivilege, func(*domain.Creds) {}), `"/tmp/rootbash"`},
		{"P2", with(detect.TamperedCredentials, func(*domain.Creds) {}), `"/tmp/rootbash"`},
		{"P4", with(detect.UntrustedProgram, func(*domain.Creds) {}), `"/tmp/rootbash"`},
		{"a cut path", with(detect.UnearnedPrivilege, func(c *domain.Creds) { c.ProgramPath, c.ProgramPathTruncated = "a/b", true }), `".../a/b"`},
		{"an unknown program", with(detect.UnearnedPrivilege, func(c *domain.Creds) { c.ProgramUnknown = true }), "null"},
		{"no execution", with(detect.UnearnedPrivilege, func(c *domain.Creds) { c.InExec = false }), "null"},
		{"no change", directShell(), "null"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expect(t, written(t, origin(), tt.alert), map[string]string{"shellwatch.program": tt.want})
		})
	}
}

func TestTheChangeOfCredentials(t *testing.T) {
	got := written(t, origin(), tamperedCredentials())
	expect(t, got, map[string]string{
		"event.action":              `"incident-escalated"`,
		"shellwatch.incident.rules": `["P1","P2"]`,
		"shellwatch.credentials": `{"found":true,"gained":["cap_setuid","cap_sys_admin"],` +
			`"new":{"effective_capabilities":["cap_setuid","cap_sys_admin"],"gid":{"effective":0,"filesystem":0,"real":0,"saved":0},` +
			`"permitted_capabilities":["cap_setuid","cap_sys_admin"],"uid":{"effective":0,"filesystem":0,"real":0,"saved":0},` +
			`"user_namespace":4026531837,"user_namespace_depth":0},` +
			`"old":{"effective_capabilities":[],"gid":{"effective":1000,"filesystem":1000,"real":1000,"saved":1000},` +
			`"permitted_capabilities":[],"uid":{"effective":1000,"filesystem":1000,"real":1000,"saved":1000},` +
			`"user_namespace":0,"user_namespace_depth":0},"written_over":true}`,
	})
	expect(t, written(t, origin(), untrustedProgram()), map[string]string{
		"shellwatch.credentials.during_exec":  "true",
		"shellwatch.credentials.found":        "null",
		"shellwatch.credentials.written_over": "null",
	})
}

func TestTheStartedByTheKernelIsSaid(t *testing.T) {
	expect(t, written(t, origin(), unexpectedHelper()), map[string]string{"shellwatch.started_by_kernel": "true"})
}

func TestTheTechniquesAndTheirParts(t *testing.T) {
	for rule, want := range map[detect.Rule]string{
		detect.DirectShell:       `{"framework":"MITRE ATT&CK","technique":{"id":["T1059"],"subtechnique":{"id":["T1059.004"]}}}`,
		detect.UnearnedPrivilege: `{"framework":"MITRE ATT&CK","technique":{"id":["T1068"]}}`,
		detect.ForeignCode:       `{"framework":"MITRE ATT&CK","technique":{"id":["T1548","T1574"],"subtechnique":{"id":["T1548.001"]}}}`,
		"R9":                     "null",
	} {
		expect(t, written(t, origin(), subject(rule)), map[string]string{"threat": want})
	}
}

func TestATechniqueIsNotRepeated(t *testing.T) {
	got := threatOf([]string{"T1059.004", "T1059", "T1059.004", "T1059.006"})
	if compact(t, got.Technique) != `{"id":["T1059"],"subtechnique":{"id":["T1059.004","T1059.006"]}}` {
		t.Errorf("technique = %s", compact(t, got.Technique))
	}
}

func TestARuleWithoutANameIsCalledByItsID(t *testing.T) {
	expect(t, written(t, origin(), subject("R9")), map[string]string{
		"message": `"R9: bash (pid 42): first reason; second reason"`,
		"rule":    `{"id":"R9","ruleset":"shellwatch"}`,
	})
}

func TestALossSaysHowManyOfEachKind(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	if err := w.Emit(lossEv()); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	got := decode(t, buf.Bytes())
	expect(t, got, map[string]string{
		"message":        `"the sensor lost 11 event(s)"`,
		"event.kind":     `"event"`,
		"event.category": "null",
		"event.type":     "null",
		"event.dataset":  `"shellwatch.loss"`,
		"event.action":   `"events-lost"`,
		"event.id":       `"RUN42-1"`,
		"event.severity": "47",
		"host.hostname":  `"web-01"`,
		"rule":           "null",
		"process":        "null",
		// In the order of the kinds, whatever that of the map was.
		"shellwatch": `{"lost":[{"count":1,"kind":"exec"},{"count":3,"kind":"fork"},{"count":5,"kind":"exit"},` +
			`{"count":2,"kind":"code"}]}`,
	})
}

func TestTheSequenceCountsAlertsAndLossesTogether(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	for _, err := range []error{w.Alert(directShell()), w.Emit(lossEv()), w.Alert(foreignCode())} {
		if err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for line := range bytes.Lines(buf.Bytes()) {
		n++
		got := decode(t, line)
		expect(t, got, map[string]string{
			"event.sequence": string(rune('0' + n)), "event.id": `"RUN42-` + string(rune('0'+n)) + `"`,
		})
	}
	if n != 3 {
		t.Errorf("%d lines, want 3", n)
	}
}

func TestOnlyLossesAreWrittenAmongTheEvents(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, origin())
	for kind := domain.Kind(0); kind < 32; kind++ {
		if kind == domain.KindLoss {
			continue
		}
		// With a loss in it, which is not what the event is about.
		if err := w.Emit(domain.Event{Kind: kind, Loss: lossEv().Loss}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Emit(domain.Event{Kind: domain.KindLoss}); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 || w.lines != 0 {
		t.Errorf("wrote %q, %d lines", buf.String(), w.lines)
	}
}

// failing is a writer that cannot be written to.
type failing struct{ err error }

func (f failing) Write([]byte) (int, error) { return 0, f.err }

func TestAWriteErrorIsReturned(t *testing.T) {
	broken := errors.New("disk full")
	long := directShell()
	long.Args = []string{strings.Repeat("a", 1<<16)}
	for name, write := range map[string]func(*Writer) error{
		"an alert":      func(w *Writer) error { return w.Alert(directShell()) },
		"a long alert":  func(w *Writer) error { return w.Alert(long) },
		"a loss":        func(w *Writer) error { return w.Emit(lossEv()) },
		"after another": func(w *Writer) error { _ = w.Emit(lossEv()); return w.Alert(directShell()) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := write(NewWriter(failing{broken}, origin())); !errors.Is(err, broken) {
				t.Errorf("error = %v, want %v", err, broken)
			}
		})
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
		"process.name", "shellwatch.file", "shellwatch.image", "shellwatch.cgroup", "container.id",
		"file.path", "host.hostname", "container.name", "orchestrator.namespace", "orchestrator.resource.name",
		"orchestrator.resource.id",
	} {
		if value := at(got, name); value != read {
			t.Errorf("%s = %q, want %q", name, value, read)
		}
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
		printableLine(t, buf.Bytes())
		if buf.Len() >= journalLine {
			t.Fatalf("the line has %d bytes", buf.Len())
		}
	})
}

func TestAModuleIsWrittenWithItsFileAndWhatTheKernelHoldsAgainstIt(t *testing.T) {
	expect(t, written(t, origin(), foreignModule()), map[string]string{
		"rule.id":                          `"K1"`,
		"rule.name":                        `"foreign-module"`,
		"threat.technique.id":              `["T1547","T1014"]`,
		"threat.technique.subtechnique.id": `["T1547.006"]`,
		"file.path":                        `"/tmp/.x/diamorphine.ko"`,
		"file.inode":                       `"950"`,
		"file.uid":                         `"1000"`,
		"shellwatch.module":                `{"from":"file","kernel_release":"6.12.0","name":"diamorphine","signature":"none","taints":["out-of-tree","unsigned"]}`,
		"shellwatch.bpf_program":           "null",
	})
	// An alert about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"shellwatch.module": "null", "shellwatch.bpf_program": "null"})
}

func TestABPFProgramIsWrittenWithItsTypeAndWhatItIsFor(t *testing.T) {
	expect(t, written(t, origin(), kernelProgram()), map[string]string{
		"rule.id":                `"K2"`,
		"rule.name":              `"kernel-program"`,
		"threat.technique.id":    `["T1014"]`,
		"shellwatch.bpf_program": `{"attach_to":"filldir64","id":61,"instructions":212,"name":"hide_entries","type":"tracing"}`,
		"shellwatch.module":      "null",
	})
}

func TestAChangeToTheAccountsIsWrittenWithTheFileAndHowItWasChanged(t *testing.T) {
	expect(t, written(t, origin(), accountChange()), map[string]string{
		"rule.id":                          `"A1"`,
		"rule.name":                        `"account-change"`,
		"threat.technique.id":              `["T1136","T1098","T1548"]`,
		"threat.technique.subtechnique.id": `["T1136.001","T1548.003"]`,
		"file.path":                        `"/etc/passwd"`,
		"file.inode":                       `"960"`,
		"file.uid":                         `"0"`,
		"shellwatch.account":               `{"how":"opened","path":"/etc/passwd","write_only":true}`,
		"shellwatch.module":                "null",
	})
	// An alert about something else says nothing of it.
	expect(t, written(t, origin(), directShell()), map[string]string{"shellwatch.account": "null"})
}
