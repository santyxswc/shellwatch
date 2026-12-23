/*
 * @file pump_test.go
 * @brief Tests of the pump with a fake source and sink.
 * @author Santiago Caicedo
 */

package app

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// fakeSource yields events numbered from 1 and then fails with end.
type fakeSource struct {
	count uint64
	next  uint64
	end   error
}

func (s *fakeSource) Next(context.Context) (domain.Event, error) {
	if s.next == s.count {
		return domain.Event{}, s.end
	}
	s.next++
	return domain.Event{Kind: domain.KindExec, BootNs: s.next}, nil
}

func (s *fakeSource) Close() error { return nil }

// fakeSink keeps the order of what it receives and fails on the event
// numbered failAt.
type fakeSink struct {
	got    []uint64
	failAt uint64
	err    error
}

func (s *fakeSink) Emit(ev domain.Event) error {
	if ev.BootNs == s.failAt {
		return s.err
	}
	s.got = append(s.got, ev.BootNs)
	return nil
}

func TestPump(t *testing.T) {
	sourceErr := errors.New("source broke")
	sinkErr := errors.New("sink broke")

	tests := []struct {
		name      string
		src       fakeSource
		sink      fakeSink
		cancelled bool
		want      []uint64
		wantErr   error
	}{
		{name: "empty source", src: fakeSource{end: io.EOF}},
		{name: "all events in order", src: fakeSource{count: 3, end: io.EOF}, want: []uint64{1, 2, 3}},
		{name: "wrapped EOF", src: fakeSource{count: 1, end: errors.Join(io.EOF)}, want: []uint64{1}},
		{
			name:      "cancelled context",
			src:       fakeSource{count: 2, end: context.Canceled},
			cancelled: true,
			want:      []uint64{1, 2},
		},
		{
			name:    "source error",
			src:     fakeSource{count: 2, end: sourceErr},
			want:    []uint64{1, 2},
			wantErr: sourceErr,
		},
		{
			name:    "sink error",
			src:     fakeSource{count: 5, end: io.EOF},
			sink:    fakeSink{failAt: 3, err: sinkErr},
			want:    []uint64{1, 2},
			wantErr: sinkErr,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancelled {
				cancel()
			}

			n, err := Pump(ctx, &tt.src, &tt.sink)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if n != uint64(len(tt.want)) {
				t.Errorf("count = %d, want %d", n, len(tt.want))
			}
			if !slices.Equal(tt.sink.got, tt.want) {
				t.Errorf("delivered %v, want %v", tt.sink.got, tt.want)
			}
		})
	}
}
