/*
 * @file metrics.go
 * @brief What the sensor says about itself, and the pump that has it say so at regular times.
 * @author Santiago Caicedo
 */

package app

import (
	"context"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// ProgramCost is what one program in the kernel has cost since it was loaded.
type ProgramCost struct {
	Name string
	// Runs and Time are zero while the kernel does not keep the count, which
	// it does with the sysctl kernel.bpf_stats_enabled.
	Runs uint64
	Time time.Duration
	// Skipped counts the times that the kernel did not run it, because another
	// one was running on that CPU. It is always kept.
	Skipped uint64
}

// SourceMetrics is what a live source knows about itself.
type SourceMetrics struct {
	// Lost counts the events that were not sent, by kind.
	Lost map[domain.Kind]uint64
	// Undecodable counts the records that did not parse, and Unasked the
	// questions that did not fit in the queue.
	Undecodable uint64
	Unasked     uint64
	Programs    []ProgramCost
}

// Metrics is the state of the sensor at one instant. Every count is from the
// start of the run: whoever misses one report loses nothing with the next.
type Metrics struct {
	Time   time.Time
	Uptime time.Duration
	// Events counts what was handled, by kind.
	Events map[domain.Kind]uint64
	Source SourceMetrics
	Detect detect.Stats
	Table  proctable.Stats
	// Processes is how many processes the table holds that have not exited.
	Processes int
	// Exceptions says how many times each exception applied.
	Exceptions []detect.Hit
	// CPU is the time that the sensor itself has used outside its programs in
	// the kernel, and MaxMemory the most memory it has had, in bytes. They are
	// zero where they cannot be read.
	CPU       time.Duration
	MaxMemory uint64
}

// Counter is a sink that counts the events on their way to another one.
type Counter struct {
	next   EventSink
	counts map[domain.Kind]uint64
}

// NewCounter returns a Counter that passes events to next.
func NewCounter(next EventSink) *Counter {
	return &Counter{next: next, counts: make(map[domain.Kind]uint64)}
}

// Emit counts the event and passes it on.
func (c *Counter) Emit(ev domain.Event) error {
	c.counts[ev.Kind]++
	return c.next.Emit(ev)
}

// Counts returns how many events of each kind there were. The map is that of
// the Counter: it changes with the next event.
func (c *Counter) Counts() map[domain.Kind]uint64 {
	return c.counts
}

// PumpEvery is Pump, and calls tick at the end of every interval and once more
// at the end of the run. It calls it between two events, so tick may read what
// the sink keeps. It is called on a machine where nothing happens as well: that
// is what tells a quiet one from a sensor that is gone.
func PumpEvery(ctx context.Context, src EventSource, sink EventSink, interval time.Duration, tick func() error) (uint64, error) {
	var total uint64
	for {
		turn, cancel := context.WithTimeout(ctx, interval)
		n, err := Pump(turn, src, sink)
		// Pump ends well when its time is over and when there is nothing more.
		over := turn.Err() == nil || ctx.Err() != nil
		cancel()
		total += n
		if err != nil {
			return total, err
		}
		if err := tick(); err != nil {
			return total, err
		}
		if over {
			return total, nil
		}
	}
}
