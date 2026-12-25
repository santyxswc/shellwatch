/*
 * @file likeness_test.go
 * @brief Tests of how a copy of a shell under another name is told: what teaches a size, what is recognised by it,
 *        and what the engine asks and says then.
 * @author Santiago Caicedo
 */

package detect

import (
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// shSize is the size of the shell of these tests.
const shSize = 125_000

// sizedEv returns the execution of a file with a size, by a process that has
// nothing to be asked about unless it is between the two pipes.
func sizedEv(k domain.ProcKey, image string, size uint64, stdio [3]domain.Descriptor, args ...string) domain.Event {
	ev := atNs(start, imageEv(k, initKey, "/bin/"+image, image, stdio))
	ev.Exec.Args, ev.Exec.ExeSize, ev.Exec.ExeMode = args, size, trustedMode
	return ev
}

func TestACopyOfAShellUnderAnotherNameRaisesAnAlert(t *testing.T) {
	s := newSensor(Options{})
	s.none(t, relayEv(), sizedEv(kidKey, "sh", shSize, [3]domain.Descriptor{}, "sh", "-c", "cp sh worker"))
	s.none(t, sizedEv(shKey, "worker", shSize, piped, "worker", "-i"))
	s.asks(t, aboutPipes())
	s.none(t, answer(start+1, aboutPipes(), pipeHolders(relayKey, relayKey)...))
	s.asks(t, aboutProcs(relayKey))
	got := s.one(t, answer(start+2, aboutProcs(relayKey), relayHeld(relayKey)...))
	if got.Rule != RelayedShell || got.Severity != SeverityHigh || got.ExeName != "worker" {
		t.Errorf("alert = %+v, want R2 high about the copy", got)
	}
	if last := got.Reasons[len(got.Reasons)-1]; !strings.Contains(last, "has the size of one") || !strings.HasSuffix(last, ": sh") {
		t.Errorf("the last reason is %q, want it to say whose size it is", last)
	}
}

func TestWhatIsAskedAboutByItsSize(t *testing.T) {
	ofUser := func(ev domain.Event) domain.Event {
		ev.Exec.ExeOwner = 1000
		return ev
	}
	sh := func() domain.Event { return sizedEv(kidKey, "sh", shSize, [3]domain.Descriptor{}, "sh") }
	worker := func(size uint64, args ...string) domain.Event { return sizedEv(shKey, "worker", size, piped, args...) }

	tests := []struct {
		name        string
		seen, event domain.Event
		asked       bool
	}{
		{name: "a copy", seen: sh(), event: worker(shSize, "worker", "-i"), asked: true},
		{name: "a copy that belongs to a user", seen: sh(), event: ofUser(worker(shSize, "worker")), asked: true},
		{name: "a copy with a byte more", seen: sh(), event: worker(shSize+1, "worker", "-i")},
		{name: "a copy that is given its program", seen: sh(), event: worker(shSize, "worker", "-c", "id")},
		{name: "a copy of what a user calls a shell", seen: ofUser(sh()), event: worker(shSize, "worker", "-i")},
		{name: "the size of a program that is no shell", seen: sizedEv(kidKey, "cat", shSize, [3]domain.Descriptor{}, "cat"), event: worker(shSize, "worker")},
		{name: "sizes that are not known", seen: sizedEv(kidKey, "sh", 0, [3]domain.Descriptor{}, "sh"), event: worker(0, "worker")},
		// To BusyBox a name that is none of its programs is an error.
		{
			name: "a copy of busybox under a name it does not have", seen: sizedEv(kidKey, "busybox", shSize, [3]domain.Descriptor{}, "sh"),
			event: worker(shSize, "worker", "sh"),
		},
		{
			name: "a copy of busybox that is told to be sh", seen: sizedEv(kidKey, "busybox", shSize, [3]domain.Descriptor{}, "sh"),
			event: worker(shSize, "sh"), asked: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSensor(Options{})
			s.none(t, tt.seen, tt.event)
			var want []domain.Question
			if tt.asked {
				want = []domain.Question{aboutPipes()}
			}
			s.asks(t, want...)
		})
	}
}

func TestTheSizesThatAreRememberedAreBounded(t *testing.T) {
	sizes := make(shellSizes)
	for size := uint64(1); size <= maxSizes+10; size++ {
		sizes.learn(&domain.Process{ExeSize: size, ExeMode: trustedMode}, "sh")
	}
	if len(sizes) != maxSizes {
		t.Errorf("%d sizes are remembered, want %d", len(sizes), maxSizes)
	}
	sizes = make(shellSizes)
	for _, name := range []string{"dash", "sh"} {
		sizes.learn(&domain.Process{ExeSize: shSize, ExeMode: trustedMode}, name)
	}
	if got := sizes[shSize]; got != "dash" {
		t.Errorf("the size is that of %q, want the first that had it", got)
	}
}
