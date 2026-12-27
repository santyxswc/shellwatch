/*
 * @file cli.go
 * @brief The command line: parses arguments, assembles the adapters each command needs and maps the outcome to
 *        an exit code.
 * @author Santiago Caicedo
 */

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/adapters/console"
	"github.com/santyxswc/shellwatch/internal/adapters/ebpfsource"
	"github.com/santyxswc/shellwatch/internal/adapters/ecs"
	"github.com/santyxswc/shellwatch/internal/adapters/eventlog"
	"github.com/santyxswc/shellwatch/internal/adapters/hostinfo"
	"github.com/santyxswc/shellwatch/internal/adapters/ocsf"
	"github.com/santyxswc/shellwatch/internal/adapters/podlogs"
	"github.com/santyxswc/shellwatch/internal/adapters/privilege"
	"github.com/santyxswc/shellwatch/internal/adapters/systemd"
	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/app/baseline"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes of the command.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// Output formats of the commands that print events.
const (
	formatText  = "text"
	formatECS   = "ecs"
	formatOCSF  = "ocsf"
	formatJSONL = "jsonl"
)

const usage = `shellwatch watches a Linux host from the kernel with eBPF.

Usage:
  shellwatch run     [-output text|ecs|ocsf|jsonl] [-show KINDS] [-exceptions FILE] [-metrics TIME] [-block]
                     [-user ID] [-hostname NAME]                watch the kernel and print alerts as they happen
  shellwatch record  -o FILE                                    record kernel events to FILE ("-" for stdout)
  shellwatch replay  [-output text|ecs|ocsf|jsonl] [-show KINDS] FILE
                                                                read a recording ("-" for stdin); needs no privileges
  shellwatch baseline FILE                                      propose exceptions from a recording, for you to review
  shellwatch doctor  [-output text|json]                        say whether the sensor can run on this machine, and why not
  shellwatch version

Text output shows alerts and, with them, the kinds of event that -show names,
separated by commas: exec, fork, exit, snapshot, cgroup, cgroup_gone, holdings,
creds, code, helpers, refused, pod, module, bpf, account, loss, or all. Without
-show it shows losses only. ecs and ocsf output are for the tools that collect logs: alerts and losses,
one JSON object per line, with the names of the Elastic Common Schema or in the
form of the Open Cybersecurity Schema Framework. See docs/alerts.md. jsonl output and
recordings carry every event and no alerts: replaying them gives the alerts again.

-exceptions names a YAML file that says which programs, by the identity of
their executable and where they run, are expected to trip a rule. The file must
belong to root, or to the user the sensor runs as, and be writable by nobody
else. See docs/exceptions.md.

-block makes the kernel refuse the execution that the first detection calls
critical: a shell or a script interpreter whose standard input and output are a
connection, and any program that such a shell tries to run. It needs the BPF
security module, and the sensor does not start without it. shellwatch doctor
says whether this kernel has it. See docs/detections/R1-direct-shell.md.

run and record load eBPF programs, which needs CAP_BPF and CAP_PERFMON (or root)
on a kernel 5.15 or newer with BTF.

-user and -hostname are for a sensor that runs in a container, where it has to
start as root and sees a name of its own: the first is the user, and the group,
that it becomes once its programs are loaded, and the second the name of the
machine in ecs and ocsf output. See docs/kubernetes.md.
`

// liveSource is the kernel event source as the commands use it.
type liveSource interface {
	app.EventSource
	app.Asker
	Lost() (map[domain.Kind]uint64, error)
	// GiveUpPrivileges leaves the process with no more than the source needs
	// from then on.
	GiveUpPrivileges() error
	// Metrics says what the source lost and what its programs cost.
	Metrics() (app.SourceMetrics, error)
}

// lateAsker passes questions on to a source that is opened after the sink
// that asks was made. Until then, and in a replay, it drops them.
type lateAsker struct {
	to app.Asker
}

// Ask passes a question on, when there is someone to ask.
func (l *lateAsker) Ask(q domain.Question) {
	if l.to != nil {
		l.to.Ask(q)
	}
}

// noAlerts is where the alerts of a run go when its output carries none.
type noAlerts struct{}

// Alert drops the alert.
func (noAlerts) Alert(detect.Alert) error {
	return nil
}

// asking returns a sink that sends events to next and, on the way, runs the
// detection engine for the questions it raises. The alerts are dropped: this
// is for output that carries events only. Without it a recording would hold no
// answers, and replaying it could not find what only an answer shows.
//
// With pods, the names of the pods of the processes are recorded too.
func asking(next app.EventSink, asker app.Asker, pods app.PodDirectory) app.EventSink {
	table := proctable.New(proctable.Options{})
	engine := detect.New(table, detect.Options{})
	return tracked(table, pods, app.NewDetector(engine, noAlerts{}, next).Asking(asker))
}

// tracked returns a sink that keeps a process table in step with the events
// and then hands them to next. With pods, which is what the node says about
// its pods, the names of the pod of a process go to the table and to next
// before the first event about it. It is nil in a replay: the names are in the
// recording already.
func tracked(table *proctable.Table, pods app.PodDirectory, next app.EventSink) app.EventSink {
	if pods != nil {
		next = app.NewPodNamer(table, table.Apply, pods, next)
	}
	return app.NewTracker(table, next)
}

// deps holds what the commands need from outside the process, so tests can
// replace it.
type deps struct {
	openLive func() (liveSource, error)
	// openBlocking opens the kernel source so that it refuses executions.
	openBlocking func(ebpfsource.Block) (liveSource, error)
	// loc is the time zone of the timestamps in text output.
	loc *time.Location
	// hostFacts collects what doctor looks at.
	hostFacts func() (app.HostFacts, error)
	// loadExceptions reads a file of exceptions.
	loadExceptions func(path string) (*config.Exceptions, error)
	// origin says which machine this is and gives the run an id of its own.
	origin func() ecs.Origin
	// ready tells whoever started the sensor that it is watching.
	ready func() error
	// pods is what the node says about its pods. It may be nil.
	pods app.PodDirectory
	// become makes the process run as another user.
	become func(id uint32) error
}

// liveDeps returns the dependencies of the real command.
func liveDeps() deps {
	return deps{
		loc:       time.Local,
		hostFacts: liveDoctorFacts,
		ready:     systemd.Ready,
		pods:      podlogs.New(podlogs.DefaultPods, podlogs.DefaultContainers),
		become:    privilege.Become,
		origin: func() ecs.Origin {
			hostname, bootID := hostinfo.Identity()
			return ecs.Origin{Version: version, Run: rand.Text(), Hostname: hostname, BootID: bootID}
		},
		loadExceptions: func(path string) (*config.Exceptions, error) {
			return config.LoadExceptions(path, config.Options{})
		},
		openLive:     func() (liveSource, error) { return openSource(ebpfsource.Options{}) },
		openBlocking: func(b ebpfsource.Block) (liveSource, error) { return openSource(ebpfsource.Options{Block: &b}) },
	}
}

// openSource opens the kernel source.
func openSource(opts ebpfsource.Options) (liveSource, error) {
	src, err := ebpfsource.Open(opts)
	if err != nil {
		// Return an untyped nil: a nil *Source inside the interface would not
		// compare equal to nil.
		return nil, err
	}
	return src, nil
}

// run executes the command line and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "run":
		return cmdRun(ctx, rest, stdout, stderr, d)
	case "record":
		return cmdRecord(ctx, rest, stdout, stderr, d)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr, d.hostFacts)
	case "replay":
		return cmdReplay(ctx, rest, stdout, stderr, d)
	case "baseline":
		return cmdBaseline(ctx, rest, stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "shellwatch %s\n", version)
		return exitOK
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "shellwatch: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}
}

// newFlagSet returns a flag set that reports errors to stderr instead of
// exiting the process.
func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("shellwatch "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseFlags parses args and requires exactly wantArgs positional arguments.
// It returns false when the command line is not usable; the reason has
// already been printed.
func parseFlags(fs *flag.FlagSet, args []string, wantArgs int, stderr io.Writer) (ok bool, code int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, exitOK
		}
		return false, exitUsage
	}
	if fs.NArg() != wantArgs {
		fmt.Fprintf(stderr, "%s: expected %d argument(s), got %d\n", fs.Name(), wantArgs, fs.NArg())
		return false, exitUsage
	}
	return true, exitOK
}

// showDefault is the kinds of event that text output prints next to the
// alerts when -show is not given. A sensor is quiet until something is wrong,
// except about its own holes.
const showDefault = "loss"

// maxUserID is the first number that is not the id of a user: the kernel keeps
// the last one of 32 bits to say "no user".
const maxUserID = 1<<32 - 1

// showAll is the value of -show that prints every kind of event.
const showAll = "all"

// output is what a command that prints was asked for.
type output struct {
	// format is the output format. show chooses the kinds of event that text
	// output prints; the other formats carry what they carry, but a value that
	// means nothing is refused for them too.
	format, show string
	w            io.Writer
	loc          *time.Location
	// except is what the engine is to stay silent about, and may be nil.
	except *detect.Exceptions
	// asker is who the engine's questions to the kernel go to. It is nil in a
	// replay: the answers are in the recording already.
	asker app.Asker
	// origin is where ecs and ocsf output say that the alerts come from.
	origin ecs.Origin
	// pods is what the node says about its pods. It is nil in a replay, and
	// for a run that is not to ask.
	pods app.PodDirectory
}

// pipeline is what stands between the events and an output.
type pipeline struct {
	sink app.EventSink
	// engine and table are what is behind the sink, for the totals of a run.
	// They are nil for a format that carries no alerts.
	engine *detect.Engine
	table  *proctable.Table
	// metrics writes how the sensor is doing. It is nil for a format that has
	// no place for it.
	metrics func(app.Metrics) error
}

// newPipeline returns the pipeline for an output.
func newPipeline(o output) (pipeline, error) {
	all := strings.TrimSpace(o.show) == showAll
	var kinds []domain.Kind
	if !all {
		var err error
		if kinds, err = parseKinds(o.show); err != nil {
			return pipeline{}, err
		}
	}
	switch o.format {
	case formatText:
		// The table and the engine see every event, whatever is printed: a
		// process that is shown is explained by others that are not.
		table := proctable.New(proctable.Options{})
		out := console.NewWriter(o.w, o.loc).WithProcesses(table)
		if !all {
			out.Only(kinds...)
		}
		engine := detect.New(table, detect.Options{Exceptions: o.except})
		return pipeline{sink: tracked(table, o.pods, app.NewDetector(engine, out, out).Asking(o.asker)), engine: engine, table: table}, nil
	case formatECS:
		table := proctable.New(proctable.Options{})
		out := ecs.NewWriter(o.w, o.origin)
		engine := detect.New(table, detect.Options{Exceptions: o.except})
		return pipeline{
			sink:   tracked(table, o.pods, app.NewDetector(engine, out, out).Asking(o.asker)),
			engine: engine, table: table, metrics: out.Metrics,
		}, nil
	case formatOCSF:
		// It has no place for how the sensor is doing: see ADR 0024.
		table := proctable.New(proctable.Options{})
		out := ocsf.NewWriter(o.w, o.origin)
		engine := detect.New(table, detect.Options{Exceptions: o.except})
		return pipeline{sink: tracked(table, o.pods, app.NewDetector(engine, out, out).Asking(o.asker)), engine: engine, table: table}, nil
	case formatJSONL:
		if o.asker == nil {
			return pipeline{sink: eventlog.NewWriter(o.w)}, nil
		}
		return pipeline{sink: asking(eventlog.NewWriter(o.w), o.asker, o.pods)}, nil
	default:
		return pipeline{}, fmt.Errorf("unknown output format %q (want %s, %s, %s or %s)", o.format, formatText, formatECS, formatOCSF, formatJSONL)
	}
}

// totals says how many alerts a run raised, for the line that closes it. It is
// empty when the output carried no alerts.
func totals(engine *detect.Engine) string {
	if engine == nil {
		return ""
	}
	s := engine.Stats()
	out := fmt.Sprintf(", %d alert(s) in %d incident(s)", s.Alerts, s.Opened)
	if s.Repeated > 0 {
		out += fmt.Sprintf(", %d more that only repeated one", s.Repeated)
	}
	if s.Excepted > 0 {
		out += fmt.Sprintf(", %d signal(s) covered by an exception", s.Excepted)
	}
	if s.Refused > 0 {
		out += fmt.Sprintf(", %d execution(s) refused", s.Refused)
	}
	return out
}

// loadExceptions reads the file of exceptions of a run and tells the operator
// what was loaded: the hash of the file, so that it can be told later which
// exceptions the sensor ran with, and what was left out.
func loadExceptions(path string, stderr io.Writer, d deps) (*config.Exceptions, error) {
	loaded, err := d.loadExceptions(path)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(stderr, "shellwatch run: %d exception(s) from %s, sha256 %s\n", loaded.Set.Len(), strconv.Quote(path), loaded.SHA256)
	for _, s := range loaded.Skipped {
		fmt.Fprintf(stderr, "shellwatch run: exception %s left out: %s\n", s.ID, strconv.Quote(s.Why))
	}
	return loaded, nil
}

// reportExceptions says how many times each exception applied. An exception
// that never applies is worth removing, and one that applies all the time is
// worth a second look.
func reportExceptions(set *detect.Exceptions, stderr io.Writer) {
	for _, hit := range set.Hits() {
		fmt.Fprintf(stderr, "shellwatch run: exception %s applied %d time(s)\n", hit.ID, hit.Count)
	}
}

// parseKinds parses a comma-separated list of kinds of event.
func parseKinds(list string) ([]domain.Kind, error) {
	var kinds []domain.Kind
	for name := range strings.SplitSeq(list, ",") {
		kind, ok := domain.ParseKind(strings.TrimSpace(name))
		if !ok {
			return nil, fmt.Errorf("unknown kind of event %q in -show", name)
		}
		kinds = append(kinds, kind)
	}
	return kinds, nil
}

// cmdRun prints live kernel events.
func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	fs := newFlagSet("run", stderr)
	format := fs.String("output", formatText, "output format: text, ecs, ocsf or jsonl")
	show := fs.String("show", showDefault, "kinds of event that text output prints next to the alerts, or all")
	exceptions := fs.String("exceptions", "", "YAML file of exceptions")
	interval := fs.Duration("metrics", 0, "how often ecs output says how the sensor is doing, such as 5m; 0 is never")
	block := fs.Bool("block", false, "refuse the execution of a shell whose standard input and output are a connection")
	user := fs.Uint("user", 0, "user id, and group id, that the sensor becomes once its programs are loaded; 0 is the one it has")
	hostname := fs.String("hostname", "", "name of the machine in ecs and ocsf output, when it is not the one this process sees")
	if ok, code := parseFlags(fs, args, 0, stderr); !ok {
		return code
	}
	if *user >= maxUserID {
		fmt.Fprintf(stderr, "shellwatch run: -user %d is not the id of a user\n", *user)
		return exitUsage
	}
	if *block && *format == formatJSONL {
		fmt.Fprintf(stderr, "shellwatch run: -block refuses what an alert is about, and %s output carries none\n", *format)
		return exitUsage
	}
	if *exceptions != "" && *format == formatJSONL {
		fmt.Fprintf(stderr, "shellwatch run: -exceptions is about alerts, and %s output carries none\n", *format)
		return exitUsage
	}
	if *interval != 0 && (*format != formatECS || *interval < time.Second) {
		fmt.Fprintln(stderr, "shellwatch run: -metrics needs -output ecs and at least one second")
		return exitUsage
	}
	// The file is read before anything is loaded into the kernel: a sensor
	// that cannot tell what it was asked to ignore must not start.
	var except *detect.Exceptions
	if *exceptions != "" {
		loaded, err := loadExceptions(*exceptions, stderr, d)
		if err != nil {
			fmt.Fprintf(stderr, "shellwatch run: %v\n", err)
			return exitError
		}
		except = loaded.Set
	}
	asker := &lateAsker{}
	origin := d.origin()
	if *hostname != "" {
		origin.Hostname = *hostname
	}
	p, err := newPipeline(output{format: *format, show: *show, w: stdout, loc: d.loc, except: except, asker: asker, origin: origin, pods: d.pods})
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch run: %v\n", err)
		return exitUsage
	}
	pump := pumpFunc(plainPump)
	if *interval != 0 {
		pump = withMetrics(*interval, p, except)
	}
	if *block {
		// The kernel side gets the list of names of the engine, and the
		// programs that the exceptions for the same rule name.
		refuse := ebpfsource.Block{Shells: detect.NamedShells(), Excepted: except.Files(detect.DirectShell)}
		open := d.openBlocking
		d.openLive = func() (liveSource, error) {
			src, err := open(refuse)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(stderr, "shellwatch run: refusing the execution of a shell on a connection; %d program(s) named by exceptions are let through\n", len(refuse.Excepted))
			for _, id := range except.NamingShells(detect.DirectShell) {
				fmt.Fprintf(stderr, "shellwatch run: WARNING: exception %s names a shell, so that shell is refused nowhere on this machine; it is still reported where the exception does not cover it\n", id)
			}
			return src, nil
		}
	}
	code := pumpLive(ctx, "run", stderr, d, uint32(*user), func(src app.Asker) (app.EventSink, func(), error) { //nolint:gosec // checked above
		asker.to = src
		return p.sink, func() {}, nil
	}, pump, func() string { return totals(p.engine) })
	if code == exitOK {
		reportExceptions(except, stderr)
	}
	return code
}

// cmdRecord writes live kernel events to a recording.
func cmdRecord(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	fs := newFlagSet("record", stderr)
	out := fs.String("o", "", "file to record to, or - for stdout (required)")
	if ok, code := parseFlags(fs, args, 0, stderr); !ok {
		return code
	}
	if *out == "" {
		fmt.Fprintln(stderr, "shellwatch record: -o FILE is required")
		return exitUsage
	}

	// A run that does not get to watch leaves no file behind: it would be empty,
	// and stop the next run, because a recording is never written over.
	watching, ready := false, d.ready
	d.ready = func() error {
		err := ready()
		watching = err == nil
		return err
	}
	return pumpLive(ctx, "record", stderr, d, 0, func(src app.Asker) (app.EventSink, func(), error) {
		if *out == "-" {
			return asking(eventlog.NewWriter(stdout), src, d.pods), func() {}, nil
		}
		f, remove, err := createRecording(*out)
		if err != nil {
			return nil, nil, err
		}
		return asking(eventlog.NewWriter(f), src, d.pods), func() {
			_ = f.Sync()
			_ = f.Close()
			remove(!watching)
		}, nil
	}, plainPump, func() string { return "" })
}

// createRecording creates the file a recording is written to.
//
// The sensor runs as root and the path may be in a directory other users can
// write to. O_EXCL refuses any path that already exists, including a symbolic
// link someone planted there, so recording can neither clobber a file nor be
// steered into writing somewhere else. Recordings hold what ran on the machine,
// so the file is private to the user who made it.
//
// done is called at the end, and removes the file if it is told to. It does it
// in the directory that was opened to create it: whoever can move that one
// cannot have a file of the same name removed somewhere else.
func createRecording(path string) (f *os.File, done func(remove bool), err error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	name := filepath.Base(path)
	f, err = dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = dir.Close()
		if errors.Is(err, os.ErrExist) {
			err = fmt.Errorf("%s already exists; recordings are never overwritten", path)
		}
		return nil, nil, err
	}
	return f, func(remove bool) {
		if remove {
			_ = dir.Remove(name)
		}
		_ = dir.Close()
	}, nil
}

// pumpFunc moves the events of a live source to a sink until it is over.
type pumpFunc func(ctx context.Context, src liveSource, sink app.EventSink) (uint64, error)

// plainPump moves the events and does nothing else.
func plainPump(ctx context.Context, src liveSource, sink app.EventSink) (uint64, error) {
	return app.Pump(ctx, src, sink)
}

// withMetrics returns a pump that has the output say how the sensor is doing
// every interval.
func withMetrics(interval time.Duration, p pipeline, except *detect.Exceptions) pumpFunc {
	return func(ctx context.Context, src liveSource, sink app.EventSink) (uint64, error) {
		start, counter := time.Now(), app.NewCounter(sink)
		return app.PumpEvery(ctx, src, counter, interval, func() error {
			source, err := src.Metrics()
			if err != nil {
				return err
			}
			now := time.Now()
			m := app.Metrics{
				Time: now, Uptime: now.Sub(start), Events: counter.Counts(), Source: source,
				Detect: p.engine.Stats(), Table: p.table.Stats(), Processes: p.table.Alive(), Exceptions: except.Hits(),
			}
			m.CPU, m.MaxMemory = hostinfo.Usage()
			return p.metrics(m)
		})
	}
}

// pumpLive opens the kernel source, then the sink, and moves events from one
// to the other until the process is asked to stop. The sink is opened second
// so that a run that cannot load its programs leaves no output behind. more is
// asked at the end for what else the closing line should say. The sink is
// given the source as the one to ask about who holds what.
//
// The first event is read when everything is open and the privileges that took
// are gone. With a user other than 0, the process becomes that user first, and
// then gives up the capabilities that let it.
func pumpLive(ctx context.Context, name string, stderr io.Writer, d deps, user uint32, openSink func(app.Asker) (app.EventSink, func(), error), pump pumpFunc, more func() string) int {
	src, err := d.openLive()
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, err)
		return exitError
	}
	defer src.Close() //nolint:errcheck // nothing useful to do with a detach error on exit

	sink, closeSink, err := openSink(src)
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, err)
		return exitError
	}
	defer closeSink()

	if user != 0 {
		if err := d.become(user); err != nil {
			fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, err)
			return exitError
		}
	}
	switch err := src.GiveUpPrivileges(); {
	case errors.Is(err, errors.ErrUnsupported):
		// Not the binary of a release: one built with the C library.
		fmt.Fprintf(stderr, "shellwatch %s: WARNING: this build cannot give up its privileges and goes on with them; build it with CGO_ENABLED=0\n", name)
	case err != nil:
		fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, err)
		return exitError
	}
	if err := d.ready(); err != nil {
		fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, err)
		return exitError
	}

	n, pumpErr := pump(ctx, src, sink)
	reportLosses(src, stderr)
	if pumpErr != nil {
		fmt.Fprintf(stderr, "shellwatch %s: %v\n", name, pumpErr)
		return exitError
	}
	fmt.Fprintf(stderr, "shellwatch %s: %d event(s)%s\n", name, n, more())
	return exitOK
}

// reportLosses tells the operator when events were lost: output with holes in
// it must not look complete.
func reportLosses(src liveSource, stderr io.Writer) {
	lost, err := src.Lost()
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch: could not read the loss counters: %v\n", err)
		return
	}
	if len(lost) == 0 {
		return
	}
	parts := make([]string, 0, len(lost))
	for kind, n := range lost {
		parts = append(parts, fmt.Sprintf("%d %s", n, kind))
	}
	sort.Strings(parts)
	fmt.Fprintf(stderr, "shellwatch: WARNING: events were lost, because the ring was full or the kernel skipped a hook: %s\n",
		strings.Join(parts, ", "))
}

// cmdReplay prints the events of a recording.
func cmdReplay(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	fs := newFlagSet("replay", stderr)
	format := fs.String("output", formatText, "output format: text, ecs, ocsf or jsonl")
	show := fs.String("show", showDefault, "kinds of event that text output prints next to the alerts, or all")
	if ok, code := parseFlags(fs, args, 1, stderr); !ok {
		return code
	}
	// A recording is replayed without exceptions: they name files by the
	// identity they have on one machine, and a recording can come from another.
	// Nor does it say which machine that was.
	p, err := newPipeline(output{format: *format, show: *show, w: stdout, loc: d.loc, origin: ecs.Origin{Version: version}})
	if err != nil {
		fmt.Fprintf(stderr, "shellwatch replay: %v\n", err)
		return exitUsage
	}

	if err := pumpRecording(ctx, fs.Arg(0), p.sink); err != nil {
		fmt.Fprintf(stderr, "shellwatch replay: %v\n", err)
		return exitError
	}
	return exitOK
}

// pumpRecording moves the events of a recording to a sink. The path "-" is
// standard input.
func pumpRecording(ctx context.Context, path string, sink app.EventSink) error {
	in := io.Reader(os.Stdin)
	if path != "-" {
		f, err := os.Open(path) //nolint:gosec // the path is the operator's own argument
		if err != nil {
			return err
		}
		defer f.Close() //nolint:errcheck // read-only file
		in = f
	}
	_, err := app.Pump(ctx, eventlog.NewReader(in), sink)
	return err
}

// noEvents is where events go when only what the rules find in them matters.
type noEvents struct{}

// Emit drops the event.
func (noEvents) Emit(domain.Event) error {
	return nil
}

// cmdBaseline prints the exceptions that a recording of this machine suggests.
// They are not usable before somebody has written the reason of each.
func cmdBaseline(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("baseline", stderr)
	if ok, code := parseFlags(fs, args, 1, stderr); !ok {
		return code
	}
	table := proctable.New(proctable.Options{})
	found := baseline.New(table)
	engine := detect.New(table, detect.Options{OnSignal: found.Signal})
	if err := pumpRecording(ctx, fs.Arg(0), app.NewTracker(table, app.NewDetector(engine, noAlerts{}, noEvents{}))); err != nil {
		fmt.Fprintf(stderr, "shellwatch baseline: %v\n", err)
		return exitError
	}
	if err := config.WriteBaseline(stdout, found, nil); err != nil {
		fmt.Fprintf(stderr, "shellwatch baseline: %v\n", err)
		return exitError
	}
	return exitOK
}
