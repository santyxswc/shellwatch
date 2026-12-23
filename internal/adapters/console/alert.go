/*
 * @file alert.go
 * @brief Prints an alert as one line of text.
 * @author Santiago Caicedo
 */

package console

import (
	"fmt"
	"strings"

	"github.com/santyxswc/shellwatch/internal/app/detect"
)

// Alert prints one alert. It is printed whatever kinds of event were chosen
// with Only: the alerts are what the output is for.
//
// The line has the shape of the line of an execution, so the same tools read
// both: who the process is, what it runs, what its standard descriptors are,
// where it came from, and then why the alert was raised. As everywhere else,
// what the watched system chose is quoted. The reasons are sentences made by
// the sensor and are quoted too, since they can carry the name of a program.
func (c *Writer) Alert(a detect.Alert) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s alert incident=%d change=%s severity=%s rule=%s",
		a.Time.In(c.loc).Format(timeLayout), a.Incident, a.Change, a.Severity, plain(string(a.Rule)))
	if name := a.Rule.Info().Name; name != "" {
		b.WriteString(" name=" + name)
	}
	b.WriteString(" " + process(a.Process))
	// What the process runs: the execution that was seen, or else the path of
	// the image of a process that was already running.
	if a.Filename != "" || a.ExePath == "" {
		fmt.Fprintf(&b, " file=%s args=%s", quote(a.Filename), quoteAll(a.Args))
	} else {
		b.WriteString(" exe=" + quote(a.ExePath))
	}
	b.WriteString(" stdio=" + stdio(&a.Process))
	if a.Peer.IsValid() {
		b.WriteString(" peer=" + end(a.Peer))
	}
	if len(a.Lineage) > 0 {
		names := make([]string, len(a.Lineage))
		for i := range a.Lineage {
			names[i] = a.Lineage[i].Comm
		}
		b.WriteString(ancestry(names, a.Complete))
	}
	b.WriteString(container(a.Container))
	fmt.Fprintf(&b, " why=%s\n", quoteAll(a.Reasons))
	_, err := c.w.Write([]byte(b.String()))
	return err
}
