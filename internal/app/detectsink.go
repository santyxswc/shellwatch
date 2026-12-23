/*
 * @file detectsink.go
 * @brief Runs the detections on the events on their way to a sink and hands the alerts to another.
 * @author Santiago Caicedo
 */

package app

import (
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// AlertSink consumes alerts.
type AlertSink interface {
	Alert(a detect.Alert) error
}

// Asker takes questions to the kernel about who holds what. It answers with
// events, through the source the events come from, so nothing is returned
// here.
type Asker interface {
	Ask(q domain.Question)
}

// Detector is a sink that hands every event on and then checks it, giving the
// alerts it causes to an AlertSink. An alert therefore comes right after the
// event that explains it.
//
// It must come after the Tracker of the process table the engine asks: the
// engine reads the state the event left.
type Detector struct {
	engine *detect.Engine
	alerts AlertSink
	next   EventSink
	asker  Asker
}

// NewDetector returns a Detector that checks events with engine, gives the
// alerts to alerts and passes the events to next.
func NewDetector(engine *detect.Engine, alerts AlertSink, next EventSink) *Detector {
	return &Detector{engine: engine, alerts: alerts, next: next}
}

// Asking makes the Detector pass on to asker what the engine wants to ask the
// kernel, and returns the Detector. Without it the questions are dropped,
// which is right for a recording: the answers are already in it.
func (d *Detector) Asking(asker Asker) *Detector {
	d.asker = asker
	return d
}

// Emit passes the event on, checks it, delivers the alerts it causes and
// passes on the questions it raises.
func (d *Detector) Emit(ev domain.Event) error {
	if err := d.next.Emit(ev); err != nil {
		return err
	}
	alerts := d.engine.Apply(ev)
	// The questions are taken even with nobody to ask, so that they do not
	// pile up in the engine.
	for _, q := range d.engine.Questions() {
		if d.asker != nil {
			d.asker.Ask(q)
		}
	}
	for _, a := range alerts {
		if err := d.alerts.Alert(a); err != nil {
			return err
		}
	}
	return nil
}
