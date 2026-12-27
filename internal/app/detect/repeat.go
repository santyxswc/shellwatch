/*
 * @file repeat.go
 * @brief Recognises an alert that says exactly what others said before, so that a routine does not bury the rest.
 * @author Santiago Caicedo
 */

package detect

import (
	"container/list"
	"crypto/sha256"
	"fmt"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
)

// shownRepeats is how many equal alerts are written one by one. After them
// only the tenth, the hundredth, the thousandth and so on are.
const shownRepeats = 3

// defaultMaxRoutines bounds how many different alerts are remembered. The one
// that was seen the longest ago is forgotten first, and its next one is
// written again: the bound costs extra alerts, never a missing one.
const defaultMaxRoutines = 1024

// likeness is the digest of everything that makes two alerts say the same.
type likeness [sha256.Size]byte

// routine is an alert that may come back, and how many times it has.
type routine struct {
	like  likeness
	times uint64
}

// repeats counts equal alerts.
type repeats struct {
	max    int
	known  map[likeness]*list.Element
	recent *list.List // of *routine, the last one seen first
}

// newRepeats returns a counter that remembers up to a number of alerts.
func newRepeats(maxRoutines int) *repeats {
	return &repeats{max: maxRoutines, known: make(map[likeness]*list.Element), recent: list.New()}
}

// alike returns what identifies an alert among its equals, and whether it may
// be held back when it repeats. line is the subject and then the processes it
// descends from.
//
// A high or critical alert never is: whoever breaks in twice in the same way is
// told twice. Nor is one with something unknown or cut, because two of those
// may differ in what is missing. Everything else that the sensor knows about
// the program, who started it, where and towards whom has to be the same.
func alike(a *Alert, f finding, line []proctable.Entry) (likeness, bool) {
	if a.Severity > SeverityMedium || len(line) < 2 {
		return likeness{}, false
	}
	parent := &line[1]
	if a.Process.Exe.IsZero() || parent.Exe.IsZero() || a.Cgroup == "" || len(a.Args) == 0 || len(parent.Args) == 0 ||
		a.ArgsTruncated || a.FilenameTruncated || parent.ArgsTruncated {
		return likeness{}, false
	}
	// A copy that a program runs of itself is another file every time. What is
	// the same is the program that asked for it, which the copy has the size
	// of. Any other file with no name stays the file it is.
	file := a.Process.Exe
	if f.rule == NamelessProgram && f.severity == SeverityLow && f.asker != nil {
		file = f.asker.Exe
	}
	relays := make([]string, len(a.Relays))
	for i := range a.Relays {
		relays[i] = a.Relays[i].Comm + "\x00" + a.Relays[i].ExePath + "\x00" + a.Relays[i].Socket.Remote.String()
	}
	above := make([]string, 0, len(line)-1)
	for i := 1; i < len(line); i++ {
		above = append(above, fmt.Sprint(line[i].Exe)+line[i].Comm)
	}
	return sha256.Sum256(fmt.Appendf(nil, "%q", []any{
		string(f.rule), a.Rules, f.severity.String(), a.Severity.String(), a.Change.String(), a.Trigger.String(), a.Reasons,
		fmt.Sprint(file), a.Process.Comm, a.Filename, a.Args, fmt.Sprint(a.Process.UID, a.Process.EUID),
		above, parent.Args,
		a.Cgroup, a.Peer.String(), relays,
	})), true
}

// seen counts an alert and returns how many equal ones there have been, this
// one included.
func (r *repeats) seen(like likeness) uint64 {
	at := r.known[like]
	if at == nil {
		for r.recent.Len() >= r.max {
			oldest := r.recent.Back()
			delete(r.known, oldest.Value.(*routine).like)
			r.recent.Remove(oldest)
		}
		at = r.recent.PushFront(&routine{like: like})
		r.known[like] = at
	}
	r.recent.MoveToFront(at)
	known := at.Value.(*routine)
	known.times++
	return known.times
}

// worthSaying reports whether the nth of some equal alerts is written.
func worthSaying(n uint64) bool {
	if n <= shownRepeats {
		return true
	}
	for n%10 == 0 {
		n /= 10
	}
	return n == 1
}
