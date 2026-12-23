/*
 * @file bench_test.go
 * @brief Cost of applying the events of a busy machine.
 * @author Santiago Caicedo
 */

package proctable

import (
	"testing"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// BenchmarkApply measures one event of a mix of forks, execs and exits:
// services that stay create short-lived commands, a hundred at a time.
func BenchmarkApply(b *testing.B) {
	const services, window, pids = 500, 100, 30000
	tab := New(Options{})
	for i := uint32(1); i <= services; i++ {
		tab.Apply(execEv(key(i, uint64(i)), initKey, "/usr/sbin/service", "service"))
	}
	forked := forkEv(shKey, initKey)
	execed := execEv(shKey, initKey, "/usr/bin/uname", "uname", "-a")
	exited := exitEv(shKey, 0)
	child := func(i uint64) (domain.ProcKey, domain.ProcKey) {
		creator := uint32(i*7%services) + 1
		return key(uint32(services+1+i%pids), 1000+i), key(creator, uint64(creator))
	}
	oldest, newest := uint64(0), uint64(0)
	for ; newest < window; newest++ {
		forked.Fork.Key, forked.Fork.Parent = child(newest)
		tab.Apply(forked)
	}

	b.ReportAllocs()
	phase := 0
	for b.Loop() {
		switch phase {
		case 0:
			forked.Fork.Key, forked.Fork.Parent = child(newest)
			tab.Apply(forked)
		case 1:
			execed.Exec.Key, execed.Exec.Parent = child(newest)
			tab.Apply(execed)
			newest++
		default:
			exited.Exit.Proc, _ = child(oldest)
			tab.Apply(exited)
			oldest++
		}
		phase = (phase + 1) % 3
	}
}
