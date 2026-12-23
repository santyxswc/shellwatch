/*
 * @file pump.go
 * @brief Use case that moves events from a source to a sink, and the two ports it depends on.
 * @author Santiago Caicedo
 */

// Package app holds the use cases of the sensor and the ports they need. It
// knows nothing about eBPF, files or terminals: adapters implement the ports
// and main wires them together.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// EventSource is where events come from: the kernel, or a recording.
type EventSource interface {
	// Next blocks until an event is available. It returns io.EOF when the
	// source has no more events and the context error when ctx is done.
	Next(ctx context.Context) (domain.Event, error)
	Close() error
}

// EventSink is where events go.
type EventSink interface {
	Emit(ev domain.Event) error
}

// Pump moves events from src to sink until the source is exhausted or ctx is
// done; both are a normal end and return a nil error. It returns the number of
// events delivered.
func Pump(ctx context.Context, src EventSource, sink EventSink) (uint64, error) {
	var n uint64
	for {
		ev, err := src.Next(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return n, nil
			}
			return n, fmt.Errorf("read event: %w", err)
		}
		if err := sink.Emit(ev); err != nil {
			return n, fmt.Errorf("write event: %w", err)
		}
		n++
	}
}
