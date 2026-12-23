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
}

// NewDetector returns a Detector that checks events with engine, gives the
// alerts to alerts and passes the events to next.
func NewDetector(engine *detect.Engine, alerts AlertSink, next EventSink) *Detector {
	return &Detector{engine: engine, alerts: alerts, next: next}
}

// Emit passes the event on, checks it and delivers the alerts it causes.
func (d *Detector) Emit(ev domain.Event) error {
	if err := d.next.Emit(ev); err != nil {
		return err
	}
	for _, a := range d.engine.Apply(ev) {
		if err := d.alerts.Alert(a); err != nil {
			return err
		}
	}
	return nil
}
