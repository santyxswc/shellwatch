/*
 * @file repeat_test.go
 * @brief Tests that only alerts that are equal in everything are held back, and never an urgent one.
 * @author Santiago Caicedo
 */

package detect

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// healthCheck is one run of a health check: a shell that gives its connection to a
// program that only reads it. The fields are what a test changes.
type healthCheck struct {
	comm, file string
	args       []string
	parentArgs []string
	exe        domain.FileID
	parentExe  domain.FileID
	uid        uint32
	cgroup     uint64
	peer       string
	cut        bool
	answers    bool
}

// usual returns the health check that repeats.
func usual() healthCheck {
	return healthCheck{
		comm: "grep", file: "/usr/bin/grep", args: []string{"grep", "-q", "UP"}, parentArgs: []string{"sh", "-c", "check"},
		exe: domain.FileID{Dev: 1, Ino: 10}, parentExe: domain.FileID{Dev: 1, Ino: 20}, cgroup: 7, peer: "127.0.0.1:9000",
	}
}

// routineSensor returns a sensor that knows two control groups.
func routineSensor(t *testing.T) sensor {
	t.Helper()
	s := newSensor(Options{})
	s.none(t, prelude()...)
	for id, path := range map[uint64]string{7: "/a", 8: "/b"} {
		s.none(t, domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: id, Path: path}})
	}
	return s
}

// run plays one run of the health check as new processes, and returns its
// alerts. n makes the processes different from those of the other runs.
func (h healthCheck) run(s sensor, n int) []Alert {
	parent, child := key(uint32(1000+2*n), uint64(1000+2*n)), key(uint32(1001+2*n), uint64(1001+2*n)) //nolint:gosec // small test numbers
	up := execEv(parent, initKey, "/bin/sh", [3]domain.Descriptor{})
	up.Exec.Args, up.Exec.Exe, up.Exec.CgroupID = h.parentArgs, h.parentExe, h.cgroup
	sock := tcpFD()
	sock.Sock.Remote = netip.MustParseAddrPort(h.peer)
	stdio := [3]domain.Descriptor{sock}
	if h.answers {
		stdio[1] = sock
	}
	ev := execEv(child, parent, h.file, stdio)
	ev.Exec.Comm, ev.Exec.Args, ev.Exec.Exe, ev.Exec.CgroupID = h.comm, h.args, h.exe, h.cgroup
	ev.Exec.UID, ev.Exec.EUID, ev.Exec.ArgsTruncated = h.uid, h.uid, h.cut
	var alerts []Alert
	for _, ev := range []domain.Event{up, ev, exitEv(child), exitEv(parent)} {
		alerts = append(alerts, s.apply(ev)...)
	}
	return alerts
}

func TestARoutineIsWrittenThreeTimesAndThenCounted(t *testing.T) {
	s := routineSensor(t)
	var written []uint64
	for n := 1; n <= 1000; n++ {
		for _, a := range usual().run(s, n) {
			written = append(written, a.Times)
			if want := map[bool]Change{false: Opened, true: Repeated}[a.Times > shownRepeats]; a.Change != want {
				t.Errorf("alert %d: change = %s, want %s", n, a.Change, want)
			}
		}
	}
	if want := []uint64{1, 2, 3, 10, 100, 1000}; !slices.Equal(written, want) {
		t.Errorf("written = %v, want %v", written, want)
	}
	if got := s.engine.Stats(); got.Alerts != 6 || got.Repeated != 994 || got.Opened != 1000 || got.Signals != 1000 {
		t.Errorf("stats = %+v", got)
	}
}

func TestAnyDifferenceIsWritten(t *testing.T) {
	changes := map[string]func(*healthCheck){
		"the name":                    func(h *healthCheck) { h.comm = "grop" },
		"the path":                    func(h *healthCheck) { h.file = "/tmp/grep" },
		"the file":                    func(h *healthCheck) { h.exe.Ino++ },
		"the arguments":               func(h *healthCheck) { h.args = []string{"grep", "-q", "UP", ""} },
		"how the arguments are split": func(h *healthCheck) { h.args = []string{"grep", "-q UP"} },
		"the user":                    func(h *healthCheck) { h.uid = 1 },
		"the control group":           func(h *healthCheck) { h.cgroup = 8 },
		"the address":                 func(h *healthCheck) { h.peer = "192.0.2.1:9000" },
		"the port":                    func(h *healthCheck) { h.peer = "127.0.0.1:9001" },
		"the file of the parent":      func(h *healthCheck) { h.parentExe.Ino++ },
		"the arguments of the parent": func(h *healthCheck) { h.parentArgs = []string{"sh"} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s := routineSensor(t)
			for n := range 20 {
				usual().run(s, n)
			}
			other := usual()
			change(&other)
			if got := other.run(s, 20); len(got) != 1 || got[0].Change != Opened || got[0].Times != 1 {
				t.Errorf("alerts = %+v, want a new one", got)
			}
		})
	}
}

func TestWhatIsUrgentOrNotWhollyKnownIsAlwaysWritten(t *testing.T) {
	changes := map[string]func(*healthCheck){
		"it answers to the network":     func(h *healthCheck) { h.answers = true },
		"it is a shell":                 func(h *healthCheck) { h.comm, h.file = "sh", "/bin/sh" },
		"arguments that were cut":       func(h *healthCheck) { h.cut = true },
		"no arguments":                  func(h *healthCheck) { h.args = nil },
		"an unknown file":               func(h *healthCheck) { h.exe = domain.FileID{} },
		"an unknown file of the parent": func(h *healthCheck) { h.parentExe = domain.FileID{} },
		"an unknown control group":      func(h *healthCheck) { h.cgroup = 99 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s := routineSensor(t)
			h := usual()
			change(&h)
			for n := range 50 {
				if got := h.run(s, n); len(got) != 1 || got[0].Change != Opened || got[0].Times != 0 {
					t.Fatalf("run %d: alerts = %+v, want one that is not counted", n, got)
				}
			}
		})
	}
}

func TestAHeldBackIncidentThatGetsWorseIsWritten(t *testing.T) {
	s := routineSensor(t)
	for n := range 5 {
		usual().run(s, n)
	}
	h := usual()
	parent, child := key(5000, 5000), key(5001, 5001)
	up := execEv(parent, initKey, "/bin/sh", [3]domain.Descriptor{})
	up.Exec.Args, up.Exec.Exe, up.Exec.CgroupID = h.parentArgs, h.parentExe, h.cgroup
	in := tcpFD()
	in.Sock.Remote = netip.MustParseAddrPort(h.peer)
	quiet := execEv(child, parent, h.file, [3]domain.Descriptor{in})
	quiet.Exec.Args, quiet.Exec.Exe, quiet.Exec.CgroupID = h.args, h.exe, h.cgroup
	s.none(t, up, quiet)
	if a := s.one(t, execEv(child, parent, "/bin/sh", [3]domain.Descriptor{in, in, in})); a.Change != Escalated || a.Severity != SeverityCritical {
		t.Errorf("alert = %+v", a)
	}
}

func TestTheOldestRoutineIsForgottenFirst(t *testing.T) {
	r := newRepeats(2)
	a, b, c := likeness{1}, likeness{2}, likeness{3}
	for _, like := range []likeness{a, b, a, c} {
		r.seen(like)
	}
	if len(r.known) != 2 || r.recent.Len() != 2 {
		t.Errorf("%d and %d are remembered, want 2", len(r.known), r.recent.Len())
	}
	if got := r.seen(a); got != 3 {
		t.Errorf("a was seen %d times, want 3", got)
	}
	if got := r.seen(b); got != 1 {
		t.Errorf("b was seen %d times, want 1: it was forgotten", got)
	}
}
