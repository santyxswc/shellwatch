/*
 * @file track_test.go
 * @brief Tests that the tracker updates the process table before the next sink sees the event.
 * @author Santiago Caicedo
 */

package app

import (
	"errors"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// sinkFunc adapts a function to EventSink.
type sinkFunc func(domain.Event) error

// Emit calls the function.
func (f sinkFunc) Emit(ev domain.Event) error { return f(ev) }

func TestTrackerAppliesTheEventBeforePassingItOn(t *testing.T) {
	table := proctable.New(proctable.Options{})
	shell := domain.ProcKey{PID: 10, StartNs: 100}
	child := domain.ProcKey{PID: 11, StartNs: 200}

	var seen []string
	tracker := NewTracker(table, sinkFunc(func(ev domain.Event) error {
		if ev.Kind != domain.KindExec {
			return nil
		}
		for _, e := range table.Lineage(ev.Exec.Key) {
			seen = append(seen, e.Comm)
		}
		return nil
	}))

	events := []domain.Event{
		{Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{Process: domain.Process{Key: shell, Comm: "bash"}}},
		{Kind: domain.KindFork, Fork: &domain.Fork{Process: domain.Process{Key: child, Parent: shell, Comm: "bash"}}},
		{Kind: domain.KindExec, Exec: &domain.Exec{Process: domain.Process{Key: child, Parent: shell, Comm: "python3"}, Filename: "/usr/bin/python3"}},
	}
	for _, ev := range events {
		if err := tracker.Emit(ev); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}

	// The sink saw the process under its new name, and where it came from.
	if len(seen) != 2 || seen[0] != "python3" || seen[1] != "bash" {
		t.Errorf("the sink saw the lineage %q, want [python3 bash]", seen)
	}
}

func TestTrackerReturnsTheErrorOfTheNextSink(t *testing.T) {
	broken := errors.New("broken pipe")
	tracker := NewTracker(proctable.New(proctable.Options{}), sinkFunc(func(domain.Event) error { return broken }))
	if err := tracker.Emit(domain.Event{Kind: domain.KindLoss, Loss: &domain.Loss{}}); !errors.Is(err, broken) {
		t.Errorf("Emit = %v, want the error of the sink", err)
	}
}
