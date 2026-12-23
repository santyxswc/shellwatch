/*
 * @file detectsink_test.go
 * @brief Tests that the detector passes an event on before its alerts and stops on the errors of either sink.
 * @author Santiago Caicedo
 */

package app

import (
	"errors"
	"slices"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// alertFunc adapts a function to AlertSink.
type alertFunc func(detect.Alert) error

// Alert calls the function.
func (f alertFunc) Alert(a detect.Alert) error { return f(a) }

// networkExec returns an execution whose standard input is a network socket.
func networkExec() domain.Event {
	p := domain.Process{Key: domain.ProcKey{PID: 10, StartNs: 1}, Comm: "sh"}
	p.Stdio[0] = domain.Descriptor{Mode: 0o140777, Sock: domain.Socket{Family: domain.AFInet}}
	return domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: p, Filename: "/bin/sh"}}
}

func TestDetectorPassesTheEventOnAndThenDeliversTheAlerts(t *testing.T) {
	brokenNext := errors.New("event sink broke")
	brokenAlerts := errors.New("alert sink broke")
	harmless := domain.Event{Kind: domain.KindLoss, Loss: &domain.Loss{}}

	tests := []struct {
		name      string
		ev        domain.Event
		nextErr   error
		alertErr  error
		want      []string
		wantErr   error
		wantFired uint64
	}{
		{name: "the event comes before its alert", ev: networkExec(), want: []string{"event", "alert"}, wantFired: 1},
		{name: "nothing fires", ev: harmless, want: []string{"event"}},
		{name: "the next sink fails", ev: networkExec(), nextErr: brokenNext, want: []string{"event"}, wantErr: brokenNext},
		{
			name: "the alert sink fails", ev: networkExec(), alertErr: brokenAlerts,
			want: []string{"event", "alert"}, wantErr: brokenAlerts, wantFired: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			engine := detect.New(proctable.New(proctable.Options{}), detect.Options{})
			detector := NewDetector(engine,
				alertFunc(func(detect.Alert) error {
					got = append(got, "alert")
					return tt.alertErr
				}),
				sinkFunc(func(domain.Event) error {
					got = append(got, "event")
					return tt.nextErr
				}))

			if err := detector.Emit(tt.ev); !errors.Is(err, tt.wantErr) {
				t.Errorf("Emit = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("calls = %v, want %v", got, tt.want)
			}
			// A failed event sink stops before the engine is asked.
			if fired := engine.Stats().Signals; fired != tt.wantFired {
				t.Errorf("signals = %d, want %d", fired, tt.wantFired)
			}
		})
	}
}
