/*
 * @file helper.go
 * @brief The detection of an unexpected helper: a program that the kernel starts by itself and was not set up to.
 * @author Santiago Caicedo
 */

package detect

import (
	"github.com/santyxswc/shellwatch/internal/domain"
)

// builtInHelpers are the paths that the source of the kernel has for the
// programs it starts by itself, for those with no setting, or with one that is
// there only once a module is loaded.
var builtInHelpers = []string{
	"/sbin/bridge-stp",
	"/sbin/drbdadm",
	"/sbin/nfs_cache_getent",
	"/sbin/nfsd-recall-failed",
	"/sbin/nfsdcltrack",
	"/sbin/ocfs2_hb_ctl",
	"/sbin/reboot",
	"/sbin/request-key",
	"/sbin/v86d",
}

// helperSet returns the paths that the kernel may start a program from.
func helperSet(h *domain.Helpers) map[string]bool {
	set := make(map[string]bool, len(h.Paths)+len(builtInHelpers))
	for _, list := range [][]string{h.Paths, builtInHelpers} {
		for _, path := range list {
			set[path] = true
		}
	}
	return set
}

// unexpectedHelper checks P5 on the execution of a program: did the kernel
// start it by itself, and is it one that it was set up to start.
//
// Which program that is comes from a string in kernel memory. Whoever can write
// there needs nothing else to be root: it puts its own path in place of the one
// of modprobe, asks for something that no module gives, and the kernel runs its
// program as root. The string is in the same place on every machine, so this is
// how many exploits end. The sensor reads those strings when it starts, and a
// container that writes the path of its own release agent is found for the same
// reason: that path was in none of them.
//
// expected is nil when it is not known what the kernel was set up to start.
// Nothing can be said then.
func unexpectedHelper(x *domain.Exec, expected map[string]bool) (finding, bool) {
	if !x.Helper || expected == nil {
		return finding{}, false
	}
	if expected[x.Filename] && !x.FilenameTruncated {
		return finding{}, false
	}
	f := finding{
		rule:     UnexpectedHelper,
		severity: SeverityHigh,
		reasons: []string{
			"the kernel started it by itself, as root, and not at the request of any process",
			"it is not one of the programs that the kernel was set up to start when the sensor did",
		},
	}
	if _, ok := interpreter(whatRuns(x.ExeName, x.Filename)); ok {
		f.severity = SeverityCritical
		f.reasons = append(f.reasons, "what it runs is a shell or another interpreter, or a script for one")
	}
	return f, true
}

// foreignHelper checks P5 on a file whose code a process is going to run. The
// kernel starts the process by itself, and whoever can write the file decides
// what it does as root, whether or not the path is the right one.
func foreignHelper(c *domain.Code) (finding, bool) {
	why := outsider("that file", c.Owner, c.Group, c.Mode, 0)
	if why == "" {
		return finding{}, false
	}
	return finding{
		rule:     UnexpectedHelper,
		severity: SeverityCritical,
		reasons: []string{
			"the kernel is about to start it by itself, as root, and not at the request of any process",
			why + ": somebody else decides what the kernel runs",
		},
	}, true
}
