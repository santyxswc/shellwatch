/*
 * @file detectsink_test.go
 * @brief Tests that the detector passes an event on before its alerts and stops on the errors of either sink.
 * @author Santiago Caicedo
 */

package app

import (
	"errors"
	"reflect"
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

// askerFunc adapts a function to Asker.
type askerFunc func(domain.Question)

// Ask calls the function.
func (f askerFunc) Ask(q domain.Question) { f(q) }

// pipedShell returns the execution of a shell between pipes, which is worth
// asking about.
func pipedShell() domain.Event {
	p := domain.Process{Key: domain.ProcKey{PID: 10, StartNs: 1}, Comm: "sh"}
	for fd := range p.Stdio {
		p.Stdio[fd] = domain.Descriptor{File: domain.FileID{Dev: 13, Ino: 100}, Mode: 0o010600}
	}
	return domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: p, Filename: "/bin/sh"}}
}

func TestDetectorPassesTheQuestionsOfTheEngineToTheAsker(t *testing.T) {
	var got []domain.Question
	engine := detect.New(proctable.New(proctable.Options{}), detect.Options{})
	detector := NewDetector(engine, alertFunc(func(detect.Alert) error { return nil }),
		sinkFunc(func(domain.Event) error { return nil })).
		Asking(askerFunc(func(q domain.Question) { got = append(got, q) }))

	if err := detector.Emit(pipedShell()); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	want := []domain.Question{{Files: []domain.FileID{{Dev: 13, Ino: 100}}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("questions = %+v, want %+v", got, want)
	}
}

func TestDetectorWithNobodyToAskDropsTheQuestions(t *testing.T) {
	engine := detect.New(proctable.New(proctable.Options{}), detect.Options{})
	detector := NewDetector(engine, alertFunc(func(detect.Alert) error { return nil }),
		sinkFunc(func(domain.Event) error { return nil }))

	if err := detector.Emit(pipedShell()); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if asked := engine.Stats().Asked; asked != 1 {
		t.Fatalf("Asked = %d, want a question to drop", asked)
	}
	if got := engine.Questions(); got != nil {
		t.Errorf("questions left in the engine: %+v", got)
	}
}
