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
	"github.com/santyxswc/shellwatch/internal/app/proctable"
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
		fmt.Fprintf(&b, " file=%s%s%s args=%s%s", quote(a.Filename), cut(a.FilenameTruncated), image(a.Filename, a.ExeName),
			quoteAll(a.Args), cut(a.ArgsTruncated))
	} else {
		b.WriteString(" exe=" + quote(a.ExePath))
	}
	b.WriteString(" stdio=" + stdio(&a.Process))
	if a.Peer.IsValid() {
		b.WriteString(" peer=" + end(a.Peer))
	}
	b.WriteString(relays(a.Relays))
	if a.Creds != nil {
		b.WriteString(change(a.Creds))
	}
	if a.Code != nil {
		b.WriteString(code(a.Code))
	}
	if a.Refused != nil {
		b.WriteString(refusal(a.Refused))
	}
	if a.Asker != nil {
		b.WriteString(askedBy(a.Asker))
	}
	if a.Module != nil {
		b.WriteString(module(a.Module))
	}
	if a.BPF != nil {
		b.WriteString(bpfProgram(a.BPF))
	}
	if a.Account != nil {
		b.WriteString(account(a.Account))
	}
	if len(a.Lineage) > 0 {
		names := make([]string, len(a.Lineage))
		for i := range a.Lineage {
			names[i] = a.Lineage[i].Comm
		}
		b.WriteString(ancestry(names, a.Complete))
	}
	b.WriteString(container(a.Container) + pod(a.Pod))
	if a.Times > 1 {
		fmt.Fprintf(&b, " times=%d", a.Times)
	}
	fmt.Fprintf(&b, " why=%s\n", quoteAll(a.Reasons))
	_, err := c.w.Write([]byte(b.String()))
	return err
}

// relays writes the processes that stand between the subject of an alert and
// the network: who each one is, which side of the subject it serves, the
// process that passes the data on for each side when there is one, and the
// connection it holds. It writes nothing when there are none.
func relays(list []detect.Relay) string {
	if len(list) == 0 {
		return ""
	}
	parts := make([]string, len(list))
	for i := range list {
		r := &list[i]
		var b strings.Builder
		fmt.Fprintf(&b, "pid=%d comm=%s", r.Key.PID, quote(r.Comm))
		if r.ExePath != "" {
			b.WriteString(" exe=" + quote(r.ExePath))
		}
		switch {
		case r.Input && r.Output:
			b.WriteString(" for=input,output")
		case r.Input:
			b.WriteString(" for=input")
		default:
			b.WriteString(" for=output")
		}
		if !r.InputVia.IsZero() {
			fmt.Fprintf(&b, " input_via=%d", r.InputVia.PID)
		}
		if !r.OutputVia.IsZero() {
			fmt.Fprintf(&b, " output_via=%d", r.OutputVia.PID)
		}
		b.WriteString(" holds=" + socket(r.Socket))
		parts[i] = b.String()
	}
	return " relays=[" + strings.Join(parts, "; ") + "]"
}

// askedBy writes the program that asked for the execution of a file with no
// name: its path when one is known, or else the name of its file, and its
// inode, which is what an exception goes by.
func askedBy(was *proctable.Image) string {
	name := was.ExePath
	if name == "" {
		name = was.ExeName
	}
	return fmt.Sprintf(" asked_by=%s asked_by_inode=%d", quote(name), was.Exe.Ino)
}
