//go:build linux && (amd64 || arm64)

/*
 * @file holders_bench_test.go
 * @brief Measures what a question to the kernel costs as the number of open files on the machine grows.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// BenchmarkQuestion times one question that matches nothing, which is the
// whole walk and none of the reporting, with more and more files open in this
// process on top of what the machine has. The difference between two sizes is
// the cost of the files in between.
//
// It runs where the kernel tests do:
//
//	SHELLWATCH_KERNEL_TESTS=1 vimto -kernel IMAGE -- go test -run '^$' -bench Question ./internal/adapters/ebpfsource/
func BenchmarkQuestion(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("needs root on a kernel with BTF")
	}
	limit := unix.Rlimit{Cur: 1 << 20, Max: 1 << 20}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		b.Skipf("cannot raise the limit of open files: %v", err)
	}
	for _, extra := range []int{0, 10_000, 100_000} {
		b.Run(fmt.Sprintf("open_files=%d", extra), func(b *testing.B) {
			null, err := os.Open(os.DevNull)
			if err != nil {
				b.Fatal(err)
			}
			defer null.Close()
			copies := make([]int, 0, extra)
			defer func() {
				for _, fd := range copies {
					_ = unix.Close(fd)
				}
			}()
			for range extra {
				fd, err := unix.Dup(int(null.Fd()))
				if err != nil {
					b.Fatalf("open file %d: %v", len(copies), err)
				}
				copies = append(copies, fd)
			}

			src, err := Open(Options{})
			if err != nil {
				b.Fatalf("Open: %v", err)
			}
			defer src.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			// A file that nothing has open.
			q := domain.Question{Files: []domain.FileID{{Dev: 1, Ino: 1}}}

			b.ResetTimer()
			for b.Loop() {
				src.Ask(q)
				for {
					ev, err := src.Next(ctx)
					if err != nil {
						b.Fatalf("Next: %v", err)
					}
					if ev.Kind == domain.KindHoldings {
						break
					}
				}
			}
		})
	}
}
