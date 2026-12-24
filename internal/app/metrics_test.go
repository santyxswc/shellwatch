/*
 * @file metrics_test.go
 * @brief Tests of the pump that has the sensor report on itself.
 * @author Santiago Caicedo
 */

package app_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// timed is a source that gives its events and then waits, as a quiet machine
// does, until its context is over.
type timed struct {
	events []domain.Event
	then   error
}

func (s *timed) Next(ctx context.Context) (domain.Event, error) {
	if len(s.events) > 0 {
		ev := s.events[0]
		s.events = s.events[1:]
		return ev, nil
	}
	if s.then != nil {
		return domain.Event{}, s.then
	}
	<-ctx.Done()
	return domain.Event{}, ctx.Err()
}

func (*timed) Close() error { return nil }

// drop is a sink that keeps nothing.
type drop struct{}

func (drop) Emit(domain.Event) error { return nil }

func TestAQuietMachineIsReportedOnToo(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ticks := 0
	n, err := app.PumpEvery(ctx, &timed{events: make([]domain.Event, 3)}, drop{}, time.Millisecond, func() error {
		if ticks++; ticks == 4 {
			cancel()
		}
		return nil
	})
	// The one more is that of the end.
	if n != 3 || err != nil || ticks < 4 || ticks > 5 {
		t.Errorf("%d events, %d ticks, err = %v", n, ticks, err)
	}
}

func TestTheEndOfARunIsReportedOnce(t *testing.T) {
	ticks := 0
	n, err := app.PumpEvery(t.Context(), &timed{events: make([]domain.Event, 2), then: io.EOF}, drop{}, time.Hour, func() error {
		ticks++
		return nil
	})
	if n != 2 || err != nil || ticks != 1 {
		t.Errorf("%d events, %d ticks, err = %v", n, ticks, err)
	}
}

func TestAnErrorEndsThePump(t *testing.T) {
	boom := errors.New("boom")
	if _, err := app.PumpEvery(t.Context(), &timed{then: boom}, drop{}, time.Hour, func() error {
		t.Error("tick after an error of the source")
		return nil
	}); !errors.Is(err, boom) {
		t.Errorf("source: err = %v", err)
	}
	if _, err := app.PumpEvery(t.Context(), &timed{then: io.EOF}, drop{}, time.Hour, func() error { return boom }); !errors.Is(err, boom) {
		t.Errorf("tick: err = %v", err)
	}
}

func TestCounterCountsByKind(t *testing.T) {
	c := app.NewCounter(drop{})
	for _, k := range []domain.Kind{domain.KindExec, domain.KindExit, domain.KindExec} {
		if err := c.Emit(domain.Event{Kind: k}); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.Counts(); got[domain.KindExec] != 2 || got[domain.KindExit] != 1 || len(got) != 2 {
		t.Errorf("counts = %v", got)
	}
}
