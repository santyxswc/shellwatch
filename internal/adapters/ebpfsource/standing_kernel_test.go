//go:build linux && (amd64 || arm64)

/*
 * @file standing_kernel_test.go
 * @brief One sensor that stays attached while the kernel tests run. The tests that need nothing special of a
 *        sensor take turns with it, and those that open one of their own are never alone on a function of the
 *        kernel, which is what took seconds.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// standing is a sensor that is opened before the first test and closed after
// the last one. It does two things.
//
// Its programs stay on the functions of the kernel. The kernels of the test
// matrix from 6.1 to 6.18 make whoever takes the last program off a function
// wait about a tenth of a second, until every task has left the code that is
// replaced, and 6.6 does the same to the first program that is attached to
// one. The sensor is on fourteen functions, so a test that opened one and
// closed it waited a second and a half or more for that alone. With this
// sensor in place, the sensor of a test adds its programs to functions that
// already have some and takes them off again, a few milliseconds each. To be
// alone on a function is done once in a run, by this sensor, and a failure of
// its Open or of its Close fails the run.
//
// And a test that asks for a sensor with no options gets this one, started
// over: see sensor.
var standing *Source

// lent says that a test has the standing sensor now.
var lent bool

// runWithStanding runs the tests with the standing sensor in place, where the
// tests can load programs at all, and returns the exit code of the run.
func runWithStanding(m *testing.M) int {
	if os.Geteuid() != 0 || supported() != nil {
		return m.Run()
	}
	var err error
	if standing, err = Open(Options{}); err != nil {
		// Every test that needs a sensor opens one the same way and says why
		// it cannot.
		standing = nil
		fmt.Fprintf(os.Stderr, "the standing sensor did not open: %v\n", err)
		return m.Run()
	}
	code := m.Run()
	if err := standing.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: close the standing sensor: %v\n", err)
		return 1
	}
	return code
}

// sensor gives the test a sensor with opts, which is detached when the test
// ends. With no options at all it is the standing one, started over, unless a
// test that is still running has it: then, and with any option, it is a sensor
// of its own.
//
// What a test finds in the standing sensor is what it would find in one it had
// just opened. Nothing that happened before is left to read, the questions
// that waited are gone, the processes and the control groups are described
// again as they are now, and a loss is counted from now. What is not as new is
// on the kernel side: the programs were verified and attached once, and their
// tables keep what they noted about the processes of earlier tests. A test
// looks for the processes that it starts itself, after it got the sensor, by
// their numbers, and the kernel does not give the number of a process that is
// over to a new one until it has been through all the other numbers.
func sensor(t *testing.T, opts Options) *Source {
	t.Helper()
	if opts != (Options{}) || standing == nil || lent {
		return alone(t, opts)
	}
	if err := standing.startOver(); err != nil {
		t.Fatalf("start the standing sensor over: %v", err)
	}
	lent = true
	links := len(standing.links)
	t.Cleanup(func() {
		lent = false
		if len(standing.links) != links {
			t.Errorf("the test left the standing sensor with %d programs attached, of %d", len(standing.links), links)
		}
	})
	return standing
}

// startOver leaves the source as Open returns one, without loading or
// attaching anything again: it is only for the standing sensor of the tests.
func (s *Source) startOver() error {
	s.pending, s.unasked, s.undecodable = nil, 0, 0

	// Whatever is in the ring happened before now.
	for {
		s.reader.SetDeadline(time.Now())
		err := s.reader.ReadInto(&s.record)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			return fmt.Errorf("empty the event ring: %w", err)
		}
	}
	// And so was whatever was lost: nobody read the ring while other tests ran.
	for wire := range wireKinds {
		total, err := s.lostOf(wire)
		if err != nil {
			return err
		}
		s.lost[wire] = total
	}
	s.sinceLossCheck = 0

	s.startup = nil
	return s.describe("")
}
