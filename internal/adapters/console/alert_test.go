/*
 * @file alert_test.go
 * @brief Tests of the line of an alert: its exact text, and that strings from the monitored system cannot reach
 *        the terminal unescaped.
 * @author Santiago Caicedo
 */

package console

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// sampleAlert returns an alert with every part of a line filled in.
func sampleAlert() detect.Alert {
	p := processNamed("bash")
	sock := domain.Descriptor{Mode: 0o140777, Sock: domain.Socket{
		Family: domain.AFInet, Type: domain.SockStream, Protocol: 6,
		Local: netip.MustParseAddrPort("10.0.0.5:40000"), Remote: netip.MustParseAddrPort("10.0.0.9:4444"),
	}}
	p.Stdio = [3]domain.Descriptor{sock, sock, {}}
	return detect.Alert{
		Time:     event(domain.KindExec).Time,
		Incident: 3, Change: detect.Opened, Severity: detect.SeverityCritical,
		Rules: []detect.Rule{detect.DirectShell}, Rule: detect.DirectShell,
		Reasons:  []string{"first reason", "second reason"},
		Peer:     netip.MustParseAddrPort("10.0.0.9:4444"),
		Process:  p,
		Filename: "/usr/bin/bash", Args: []string{"bash", "-i"},
		Lineage:   []detect.Ancestor{{Comm: "bash"}, {Comm: "sshd"}, {Comm: "systemd"}},
		Complete:  true,
		Container: strings.Repeat("3f2a9c1d", 8),
	}
}

// printed returns what the writer prints for an alert.
func printed(t *testing.T, a detect.Alert) string {
	t.Helper()
	var buf bytes.Buffer
	if err := NewWriter(&buf, testZone).Alert(a); err != nil {
		t.Fatalf("Alert: %v", err)
	}
	return buf.String()
}

func TestAlertLine(t *testing.T) {
	const (
		stdioText = "stdio=[tcp:10.0.0.5:40000->10.0.0.9:4444 tcp:10.0.0.5:40000->10.0.0.9:4444 -]"
		subject   = `pid=42 ppid=7 uid=1000 euid=0 comm="bash" file="/usr/bin/bash" args=["bash" "-i"] ` + stdioText
		tail      = ` peer=10.0.0.9:4444 lineage=["systemd" "sshd" "bash"] container=3f2a9c1d3f2a why=["first reason" "second reason"]` + "\n"
	)
	escalated := sampleAlert()
	escalated.Change, escalated.Severity = detect.Escalated, detect.SeverityHigh

	bare := sampleAlert()
	bare.Peer, bare.Lineage, bare.Container, bare.Args, bare.Reasons = netip.AddrPort{}, nil, "", nil, nil

	unknown := bare
	unknown.Rule = "R9"

	// A process that was already running: no execution was seen, only the
	// path of its image is known.
	running := bare
	running.Filename, running.ExePath = "", "/usr/bin/ba\x1bsh"

	nameless := bare
	nameless.Filename = ""

	tests := []struct {
		name  string
		alert detect.Alert
		want  string
	}{
		{
			"opened", sampleAlert(),
			"08:04:05.123456 alert incident=3 change=opened severity=critical rule=R1 name=direct-shell " + subject + tail,
		},
		{
			"escalated", escalated,
			"08:04:05.123456 alert incident=3 change=escalated severity=high rule=R1 name=direct-shell " + subject + tail,
		},
		{
			"without peer, lineage or container", bare,
			"08:04:05.123456 alert incident=3 change=opened severity=critical rule=R1 name=direct-shell " +
				`pid=42 ppid=7 uid=1000 euid=0 comm="bash" file="/usr/bin/bash" args=[] ` + stdioText + " why=[]\n",
		},
		{
			"a process that was already running", running,
			"08:04:05.123456 alert incident=3 change=opened severity=critical rule=R1 name=direct-shell " +
				`pid=42 ppid=7 uid=1000 euid=0 comm="bash" exe="/usr/bin/ba\x1bsh" ` + stdioText + " why=[]\n",
		},
		{
			"nothing known about what runs", nameless,
			"08:04:05.123456 alert incident=3 change=opened severity=critical rule=R1 name=direct-shell " +
				`pid=42 ppid=7 uid=1000 euid=0 comm="bash" file="" args=[] ` + stdioText + " why=[]\n",
		},
		{
			"a rule without a name", unknown,
			"08:04:05.123456 alert incident=3 change=opened severity=critical rule=R9 " +
				`pid=42 ppid=7 uid=1000 euid=0 comm="bash" file="/usr/bin/bash" args=[] ` + stdioText + " why=[]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := printed(t, tt.alert); got != tt.want {
				t.Errorf("line = %q\nwant   %q", got, tt.want)
			}
		})
	}
}

func TestAlertLineShowsTheRelays(t *testing.T) {
	conn := domain.Socket{
		Family: domain.AFInet, Type: domain.SockStream, Protocol: 6,
		Local: netip.MustParseAddrPort("10.0.0.5:40000"), Remote: netip.MustParseAddrPort("10.0.0.9:4444"),
	}
	const holds = " holds=tcp:10.0.0.5:40000->10.0.0.9:4444"
	nc := detect.Relay{
		Key: domain.ProcKey{PID: 30}, Comm: "nc", ExePath: "/usr/bin/nc", Input: true, Output: true, Socket: conn,
	}
	behindIn, behindOut, behindBoth := nc, nc, nc
	behindIn.InputVia = domain.ProcKey{PID: 32}
	behindOut.OutputVia = domain.ProcKey{PID: 33}
	behindBoth.InputVia, behindBoth.OutputVia = behindIn.InputVia, behindOut.OutputVia
	from := detect.Relay{Key: domain.ProcKey{PID: 30}, Comm: "curl", Input: true, Socket: conn}
	to := detect.Relay{Key: domain.ProcKey{PID: 31}, Comm: "a\x1bb", ExePath: "/tmp/x y", Output: true, Socket: conn}

	tests := []struct {
		name   string
		relays []detect.Relay
		want   string
	}{
		{
			name: "one relay for both sides", relays: []detect.Relay{nc},
			want: ` relays=[pid=30 comm="nc" exe="/usr/bin/nc" for=input,output` + holds + `]`,
		},
		{
			name: "behind another process on the input", relays: []detect.Relay{behindIn},
			want: ` relays=[pid=30 comm="nc" exe="/usr/bin/nc" for=input,output input_via=32` + holds + `]`,
		},
		{
			name: "behind another process on the output", relays: []detect.Relay{behindOut},
			want: ` relays=[pid=30 comm="nc" exe="/usr/bin/nc" for=input,output output_via=33` + holds + `]`,
		},
		{
			name: "behind another process on each side", relays: []detect.Relay{behindBoth},
			want: ` relays=[pid=30 comm="nc" exe="/usr/bin/nc" for=input,output input_via=32 output_via=33` + holds + `]`,
		},
		{
			name: "two relays", relays: []detect.Relay{from, to},
			want: ` relays=[pid=30 comm="curl" for=input` + holds + `; ` +
				`pid=31 comm="a\x1bb" exe="/tmp/x y" for=output` + holds + `]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Relays = tt.relays
			// The relays come between the peer and the lineage.
			want := " peer=10.0.0.9:4444" + tt.want + " lineage="
			if got := printed(t, a); !strings.Contains(got, want) {
				t.Errorf("line = %q\nwant it to hold %q", got, want)
			}
		})
	}
}

func TestAlertLineNamesTheImageWhenThePathDoesNot(t *testing.T) {
	tests := []struct {
		name, filename, image, exePath string
		want                           string
	}{
		{name: "a link", filename: "/tmp/worker", image: "bash", want: ` file="/tmp/worker" image="bash" args=`},
		{name: "a script", filename: "/tmp/job", image: "python3.12", want: ` file="/tmp/job" image="python3.12" args=`},
		{name: "the same name", filename: "/usr/bin/bash", image: "bash", want: ` file="/usr/bin/bash" args=`},
		{name: "no image name", filename: "/tmp/worker", want: ` file="/tmp/worker" args=`},
		{
			name: "a name to escape", filename: "/tmp/worker", image: "a\x1b\nb",
			want: ` file="/tmp/worker" image="a\x1b\nb" args=`,
		},
		{name: "only the path of the running file", exePath: "/bin/bash", image: "bash", want: ` exe="/bin/bash" stdio=`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Filename, a.ExeName, a.ExePath = tt.filename, tt.image, tt.exePath
			got := printed(t, a)
			if !strings.Contains(got, tt.want) {
				t.Errorf("line = %q\nwant it to hold %q", got, tt.want)
			}
			if strings.Count(got, " image=") != strings.Count(tt.want, " image=") {
				t.Errorf("line = %q has another image field than expected", got)
			}
		})
	}
}

func TestAlertLineShowsTheChangeOfCredentials(t *testing.T) {
	rooted := credsEvent(false, func(c *domain.Cred) { c.UID, c.EUID = 0, 0 }).Creds
	suid := credsEvent(true, func(c *domain.Cred) { c.EUID, c.Permitted = 0, 1<<41-1 }).Creds
	inside := credsEvent(false, func(c *domain.Cred) { c.UID, c.UserNSLevel = 0, 1 }).Creds

	toRoot := func(c *domain.Cred) { c.UID = 0 }
	written := asFound(credsEvent(false, toRoot), true, true).Creds
	swapped := asFound(credsEvent(false, toRoot), true, false).Creds

	tests := []struct {
		name  string
		creds *domain.Creds
		want  string
	}{
		{name: "none"},
		{name: "ids", creds: rooted, want: " ids=[uid=1000->0 euid=1000->0]"},
		{name: "an execution", creds: suid, want: " ids=[euid=1000->0] gained=[41 capabilities] during=exec"},
		{name: "inside a namespace", creds: inside, want: " ids=[uid=1000->0] userns_level=0->1"},
		{name: "written over", creds: written, want: " ids=[uid=1000->0] found=written-over"},
		{name: "replaced", creds: swapped, want: " ids=[uid=1000->0] found=replaced"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Creds = tt.creds
			// The change comes between the peer and the lineage.
			want := " peer=10.0.0.9:4444" + tt.want + " lineage="
			if got := printed(t, a); !strings.Contains(got, want) {
				t.Errorf("line = %q\nwant it to hold %q", got, want)
			}
		})
	}
}

func TestAlertShowsAContainerOnlyForAWholeShortID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		want string
	}{
		{"none", "", ""},
		{"too short", "3f2a9c1d5e7", ""},
		{"exactly twelve", "3f2a9c1d5e7b", " container=3f2a9c1d5e7b"},
		{"longer is cut", "3f2a9c1d5e7b0011", " container=3f2a9c1d5e7b"},
		{"not letters and digits", "ab cd\nef\x1bghijklmn", ` container="ab cd\nef\x1bghi"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Container = tt.id
			got := printed(t, a)
			_, after, found := strings.Cut(got, `"bash"]`)
			if !found {
				t.Fatalf("no lineage in %q", got)
			}
			if shown, _, _ := strings.Cut(after, " why="); shown != tt.want {
				t.Errorf("after the lineage: %q, want %q", shown, tt.want)
			}
		})
	}
}

func TestAlertLineageIsOldestFirstAndSaysWhenItIsCut(t *testing.T) {
	ancestors := func(n int) []detect.Ancestor {
		line := make([]detect.Ancestor, n)
		for i := range line {
			line[i].Comm = fmt.Sprintf("p%d", i)
		}
		return line
	}
	const sixteen = `"p15" "p14" "p13" "p12" "p11" "p10" "p9" "p8" "p7" "p6" "p5" "p4" "p3" "p2" "p1" "p0"]`
	tests := []struct {
		name     string
		n        int
		complete bool
		want     string
	}{
		{"complete", 2, true, ` lineage=["p1" "p0"]`},
		{"incomplete", 2, false, ` lineage=[... "p1" "p0"]`},
		{"sixteen", 16, true, ` lineage=[` + sixteen},
		{"more than sixteen", 17, true, ` lineage=[... ` + sixteen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Lineage, a.Complete = ancestors(tt.n), tt.complete
			if got := printed(t, a); !strings.Contains(got, tt.want+" container=") {
				t.Errorf("line = %q\nwant it to contain %q", got, tt.want)
			}
		})
	}
}

func TestAlertEscapesHostileStrings(t *testing.T) {
	hostile := []string{
		"\x1b[2J\x1b[31m", "a\nb alert incident=9", "a\rb", "\x00\x07\x08\x7f", "\xff\xfe\xc0",
		"\u0085\u009b", "\u2028\u2029", "\u202eevil", `" why=["forged"]`,
	}
	for _, s := range hostile {
		t.Run(fmt.Sprintf("%q", s), func(t *testing.T) {
			a := sampleAlert()
			a.Process.Comm = s
			a.Filename = s
			a.Args = []string{s, s}
			a.Lineage = []detect.Ancestor{{Comm: s, ExePath: s}, {Comm: s}}
			a.Reasons = []string{s}
			a.Rule = detect.Rule(s)
			a.Container = s + strings.Repeat("x", 12)
			a.ExePath, a.Cgroup = s, s
			a.Peer = netip.AddrPortFrom(netip.MustParseAddr("fe80::1").WithZone(s), 1)
			a.Process.Stdio[0].Sock.Family = domain.AFInet6
			a.Process.Stdio[0].Sock.Remote = a.Peer

			got := printed(t, a)
			body, ok := strings.CutSuffix(got, "\n")
			if !ok || !utf8.ValidString(body) {
				t.Fatalf("line = %q, want one valid line", got)
			}
			if i := strings.IndexFunc(body, func(r rune) bool { return !unicode.IsPrint(r) }); i >= 0 {
				t.Errorf("an unprintable character reached the output at %d: %q", i, got)
			}
		})
	}
}

func TestAlertsArePrintedWhateverOnlyChose(t *testing.T) {
	for _, w := range []struct {
		name   string
		choose func(*Writer) *Writer
	}{
		{"losses only", func(w *Writer) *Writer { return w.Only(domain.KindLoss) }},
		{"nothing", func(w *Writer) *Writer { return w.Only() }},
	} {
		t.Run(w.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := w.choose(NewWriter(&buf, testZone)).Alert(sampleAlert()); err != nil {
				t.Fatalf("Alert: %v", err)
			}
			if !strings.Contains(buf.String(), " alert incident=3 ") {
				t.Errorf("output = %q, want the alert", buf.String())
			}
		})
	}
}

func TestAlertReturnsWriteErrors(t *testing.T) {
	broken := errors.New("broken pipe")
	if err := NewWriter(failingWriter{err: broken}, testZone).Alert(sampleAlert()); !errors.Is(err, broken) {
		t.Errorf("Alert = %v, want %v", err, broken)
	}
}

func TestPlainQuotesAnythingButLettersAndDigits(t *testing.T) {
	tests := []struct{ in, want string }{
		{"R1", "R1"},
		{"azAZ09", "azAZ09"},
		{"", ""},
		{"a b", `"a b"`},
		{"a-b", `"a-b"`},
		{"a\n", `"a\n"`},
		{"é", `"é"`},
		{"\xff", `"\xff"`},
		// The neighbours of the ranges of letters and digits.
		{"/", `"/"`}, {":", `":"`}, {"@", `"@"`}, {"[", `"["`}, {"`", "\"`\""}, {"{", `"{"`},
	}
	for _, tt := range tests {
		if got := plain(tt.in); got != tt.want {
			t.Errorf("plain(%q) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

func TestAlertLineShowsTheFileOfCode(t *testing.T) {
	tests := []struct {
		name string
		code *domain.Code
		want string
	}{
		{name: "none"},
		{
			name: "a file of a user", code: codeEvent("/tmp/evil.so", false, 0o100755).Code,
			want: ` code="/tmp/evil.so" owner=1000 group=1001 mode=0755`,
		},
		{
			name: "a file being executed", code: during(codeEvent("/tmp/evil", false, 0o100755), true, false).Code,
			want: ` code="/tmp/evil" owner=1000 group=1001 mode=0755 during=exec`,
		},
		{
			name: "a path that was cut, with control characters", code: codeEvent("a\x1b\r/e.so", true, 0o100777).Code,
			want: ` code="a\x1b\r/e.so" (truncated) owner=1000 group=1001 mode=0777`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.Code = tt.code
			// The file comes between the peer and the lineage.
			want := " peer=10.0.0.9:4444" + tt.want + " lineage="
			got := printed(t, a)
			if !strings.Contains(got, want) {
				t.Errorf("line = %q\nwant it to hold %q", got, want)
			}
			if strings.ContainsAny(strings.TrimSuffix(got, "\n"), "\x1b\r\n") {
				t.Errorf("line = %q holds control characters", got)
			}
		})
	}
}

func TestAlertLineShowsWhatWasRefused(t *testing.T) {
	a := sampleAlert()
	a.Change, a.Trigger = detect.Refused, domain.KindRefused
	a.Refused = refusedEvent("/bin/sh", "dash", true, false).Refused
	a.Reasons = append(a.Reasons, "the execution was refused")
	got := printed(t, a)
	for _, want := range []string{
		" change=refused ",
		` peer=10.0.0.9:4444 refused="/bin/sh" image="dash" because=file lineage=`,
		`"the execution was refused"]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("line = %q\nwant it to hold %q", got, want)
		}
	}
	if plain := printed(t, sampleAlert()); strings.Contains(plain, "refused") {
		t.Errorf("line = %q says that something was refused", plain)
	}
}

func TestAlertLineShowsWhoAskedForAFileWithNoName(t *testing.T) {
	a := sampleAlert()
	a.Rule, a.Rules = detect.NamelessProgram, []detect.Rule{detect.NamelessProgram}
	a.Asker = &proctable.Image{Exe: domain.FileID{Dev: 8, Ino: 700}, ExeName: "python3.14", ExePath: "/usr/bin/python3"}
	if got, want := printed(t, a), ` rule=X1 name=nameless-program `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if got, want := printed(t, a), ` asked_by="/usr/bin/python3" asked_by_inode=700 lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	// Without a path it is the name of the file, which the watched system chose.
	a.Asker.ExePath, a.Asker.ExeName = "", "py\x1b[2Jthon"
	if got, want := printed(t, a), ` asked_by="py\x1b[2Jthon" asked_by_inode=700 `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if plain := printed(t, sampleAlert()); strings.Contains(plain, "asked_by") {
		t.Errorf("line = %q says that somebody asked", plain)
	}
}

func TestAlertLineMarksWhatDidNotFit(t *testing.T) {
	tests := []struct {
		name            string
		filename, args  bool
		image, contains string
	}{
		{name: "nothing", contains: ` file="/usr/bin/bash" args=["bash" "-i"] stdio=`},
		{name: "the filename", filename: true, contains: ` file="/usr/bin/bash" (truncated) args=["bash" "-i"] stdio=`},
		{name: "the arguments", args: true, contains: ` file="/usr/bin/bash" args=["bash" "-i"] (truncated) stdio=`},
		{name: "both, with the name of the image", filename: true, args: true, image: "dash",
			contains: ` file="/usr/bin/bash" (truncated) image="dash" args=["bash" "-i"] (truncated) stdio=`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sampleAlert()
			a.FilenameTruncated, a.ArgsTruncated, a.ExeName = tt.filename, tt.args, tt.image
			if got := printed(t, a); !strings.Contains(got, tt.contains) {
				t.Errorf("line = %q\nwant it to hold %q", got, tt.contains)
			}
		})
	}
}

func TestAlertLineShowsTheModuleThatWasLoaded(t *testing.T) {
	a := sampleAlert()
	a.Rule, a.Rules = detect.ForeignModule, []detect.Rule{detect.ForeignModule}
	a.Module = &domain.Module{
		Name: "lab", Taints: domain.TaintOutOfTree | 1<<15, FromFile: true, Owner: 1000, Group: 100, Mode: 0o100644,
		Path: "/tmp/x/lab.ko",
	}
	if got, want := printed(t, a), ` rule=K1 name=foreign-module `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if got, want := printed(t, a), ` module="lab" from="/tmp/x/lab.ko" owner=1000 group=100 mode=0644 taints=out-of-tree,0x8000 lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	// The name is what the module says, and the path what the watched system chose.
	a.Module = &domain.Module{Name: "la\x1b[2Jb", FromMemory: true, SigChecked: true, Signed: true}
	if got, want := printed(t, a), ` module="la\x1b[2Jb" from=memory signature=valid `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	a.Module = &domain.Module{Name: "lab", FromFile: true, Nameless: true, Anonymous: true, SigChecked: true}
	if got, want := printed(t, a), ` file=anonymous signature=none `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if plain := printed(t, sampleAlert()); strings.Contains(plain, "module=") || strings.Contains(plain, "bpf=") {
		t.Errorf("line = %q says that something was loaded", plain)
	}
}

func TestAlertLineShowsTheBPFProgramThatWasLoaded(t *testing.T) {
	a := sampleAlert()
	a.Rule, a.Rules = detect.KernelProgram, []detect.Rule{detect.KernelProgram}
	a.BPF = &domain.BPFProgram{ID: 61, Type: domain.BPFTracing, Name: "hi\x1b[2Jde", AttachTo: "filldir64"}
	if got, want := printed(t, a), ` rule=K2 name=kernel-program `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if got, want := printed(t, a), ` bpf=61 type=tracing name="hi\x1b[2Jde" attach_to="filldir64" lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	a.BPF = &domain.BPFProgram{ID: 7, Type: 99}
	if got, want := printed(t, a), ` bpf=7 type=type(99) lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
}

func TestAlertLineShowsTheFileOfTheAccountsThatWasChanged(t *testing.T) {
	a := sampleAlert()
	a.Rule, a.Rules = detect.AccountChange, []detect.Rule{detect.AccountChange}
	a.Account = &domain.AccountChange{
		Dir: domain.DirEtc, Name: "passwd", How: domain.AccountRenamed, Other: "passwd+", OtherHere: true,
		File: domain.FileID{Dev: 8, Ino: 960}, Owner: 0, Group: 0, Mode: 0o100644, Links: 1,
	}
	if got, want := printed(t, a), ` rule=A1 name=account-change `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if got, want := printed(t, a), ` changed="/etc/passwd" how=renamed other="passwd+" owner=0 group=0 mode=0644 links=1 lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	// The names are what somebody chose, and may be cut.
	a.Account = &domain.AccountChange{
		Dir: domain.DirSudoers, Name: "la\x1b[2Jb", NameTruncated: true, How: domain.AccountOpened, Created: true, WriteOnly: true,
		File: domain.FileID{Dev: 8, Ino: 961}, Owner: 1000, Group: 100, Mode: 0o104440, Links: 2,
	}
	if got, want := printed(t, a), ` changed="/etc/sudoers.d/la\x1b[2Jb" (truncated) how=opened created write-only owner=1000 group=100 mode=4440 links=2 lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	// A symbolic link has no file to tell about.
	a.Account = &domain.AccountChange{Dir: domain.DirEtc, Name: "doas.conf", How: domain.AccountSymlinked, Other: "/tmp/\nx", OtherTruncated: true}
	if got, want := printed(t, a), ` changed="/etc/doas.conf" how=symlinked other="/tmp/\nx" (truncated) lineage=`; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	a.Account = &domain.AccountChange{Dir: domain.DirEtc, Name: "group", How: domain.AccountWritten, Mapped: true, File: domain.FileID{Ino: 1}, Mode: 0o100644, Links: 1}
	if got, want := printed(t, a), ` changed="/etc/group" how=written mapped owner=0 `; !strings.Contains(got, want) {
		t.Errorf("line = %q\nwant it to hold %q", got, want)
	}
	if plain := printed(t, sampleAlert()); strings.Contains(plain, "changed=") {
		t.Errorf("line = %q says that a file was changed", plain)
	}
}
