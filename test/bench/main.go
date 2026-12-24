//go:build linux

/*
 * @file main.go
 * @brief Measures what the sensor costs: the same work with it and without it, in turns, and the time of each of its programs.
 * @author Santiago Caicedo
 */

// Command bench runs a workload with the sensor and without it, many times in
// turns, and writes the difference as a Markdown table. It loads the sensor
// into the running kernel, so it is for machines that are thrown away.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// workload is something that a machine does.
type workload struct {
	name string
	// units is how many things of the kind called unit one run does.
	units int
	unit  string
	run   func() error
}

// report is what the sensor says about itself, in its last line of metrics.
type report struct {
	Events    uint64  `json:"events"`
	Lost      uint64  `json:"events_lost"`
	CPU       float64 `json:"cpu_seconds"`
	MaxMemory uint64  `json:"max_memory_bytes"`
	Programs  []struct {
		Name string `json:"name"`
		Runs uint64 `json:"runs"`
		Time int64  `json:"time_ns"`
	} `json:"programs"`
}

// sensor is a run of shellwatch.
type sensor struct {
	cmd    *exec.Cmd
	output string
}

// start runs the sensor and returns once it is watching.
func start(binary, dir string) (*sensor, error) {
	out, err := os.CreateTemp(dir, "sensor-")
	if err != nil {
		return nil, err
	}
	defer out.Close()                                                                                      //nolint:errcheck // the child has its own descriptor
	s := &sensor{cmd: exec.Command(binary, "run", "-output", "ecs", "-metrics", "1s"), output: out.Name()} //nolint:gosec // the operator names it
	s.cmd.Stdout, s.cmd.Stderr = out, os.Stderr
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	// The first line of metrics says that it is watching.
	for range 200 {
		time.Sleep(50 * time.Millisecond)
		if r, err := s.last(); err == nil && r.Events > 0 {
			return s, nil
		}
	}
	return nil, errors.New("the sensor did not begin to watch")
}

// last returns the last line of metrics.
func (s *sensor) last() (report, error) {
	file, err := os.Open(s.output)
	if err != nil {
		return report{}, err
	}
	defer file.Close() //nolint:errcheck // read-only file
	var last report
	found := false
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var doc struct {
			Shellwatch struct {
				Metrics *report `json:"metrics"`
			} `json:"shellwatch"`
		}
		if json.Unmarshal(lines.Bytes(), &doc) == nil && doc.Shellwatch.Metrics != nil {
			last, found = *doc.Shellwatch.Metrics, true
		}
	}
	if !found {
		return report{}, errors.New("no metrics yet")
	}
	return last, lines.Err()
}

// stop ends the sensor and returns its last metrics.
func (s *sensor) stop() (report, error) {
	if err := s.cmd.Process.Signal(syscall.SIGINT); err != nil {
		return report{}, err
	}
	if err := s.cmd.Wait(); err != nil {
		return report{}, err
	}
	return s.last()
}

// programs starts n programs that do nothing, some at a time.
func programs(n, workers int) error {
	path, err := exec.LookPath("true")
	if err != nil {
		return err
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for w := range workers {
		wg.Go(func() {
			for next.Add(1) <= int64(n) {
				p, err := os.StartProcess(path, []string{"true"}, &os.ProcAttr{})
				if err == nil {
					_, err = p.Wait()
				}
				if err != nil {
					errs[w] = err
					return
				}
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// compile builds many small files of C with make, as a project does.
func compile(dir string, files int) (func() error, error) {
	var rules bytes.Buffer
	rules.WriteString("all:")
	for i := range files {
		fmt.Fprintf(&rules, " f%d.o", i)
		source := fmt.Sprintf("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\nint f%d(int a) { char b[64]; snprintf(b, sizeof b, \"%%d\", a); return (int)strlen(b) + atoi(b); }\n", i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.c", i)), []byte(source), 0o600); err != nil {
			return nil, err
		}
	}
	rules.WriteString("\n%.o: %.c\n\t@cc -O1 -c $< -o $@\n")
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), rules.Bytes(), 0o600); err != nil {
		return nil, err
	}
	return func() error {
		out, err := exec.Command("make", "-B", "-s", "-C", dir, "-j", strconv.Itoa(runtime.NumCPU())).CombinedOutput() //nolint:gosec // its own directory
		if err != nil {
			return fmt.Errorf("make: %w: %s", err, out)
		}
		return nil
	}, nil
}

// median returns the middle of some numbers.
func median(list []float64) float64 {
	list = slices.Sorted(slices.Values(list))
	if n := len(list); n%2 == 0 {
		return (list[n/2-1] + list[n/2]) / 2
	}
	return list[len(list)/2]
}

// timed returns how many seconds a run of a workload takes.
func timed(w *workload) (float64, error) {
	begin := time.Now()
	err := w.run()
	return time.Since(begin).Seconds(), err
}

// measure runs a workload with the sensor and without it, in turns, and prints
// the row of the table. The order changes in each round, so that a machine
// that gets slower or faster does so for both. What is given is the median of
// the differences of each round, and between which values half of them are.
func measure(w *workload, rounds int, binary, dir string) (report, error) {
	if err := w.run(); err != nil { // warms the caches
		return report{}, err
	}
	var without, with, extra []float64
	var last report
	for round := range rounds {
		var times [2]float64
		for turn := range 2 {
			on := (round+turn)%2 == 1
			var s *sensor
			var err error
			if on {
				if s, err = start(binary, dir); err != nil {
					return report{}, err
				}
			}
			seconds, err := timed(w)
			if err != nil {
				return report{}, err
			}
			if on {
				times[1] = seconds
				if last, err = s.stop(); err != nil {
					return report{}, err
				}
			} else {
				times[0] = seconds
			}
		}
		without, with = append(without, times[0]), append(with, times[1])
		extra = append(extra, 100*(times[1]/times[0]-1))
	}
	sorted := slices.Sorted(slices.Values(extra))
	perUnit := (median(with) - median(without)) / float64(w.units) * 1e6
	fmt.Printf("| %s | %.2f s | %.2f s | %+.1f %% (%+.1f to %+.1f) | %.0f µs for each %s | %d of %d |\n", w.name, median(without), median(with),
		median(extra), sorted[len(sorted)/4], sorted[(3*len(sorted))/4], perUnit, w.unit, last.Lost, last.Events)
	return last, nil
}

// costs prints the time of each program in the kernel.
func costs(r *report) {
	fmt.Print("\n| Program | Runs | Mean time |\n| --- | --- | --- |\n")
	for _, p := range r.Programs {
		if p.Runs > 0 {
			fmt.Printf("| `%s` | %d | %.0f ns |\n", p.Name, p.Runs, float64(p.Time)/float64(p.Runs))
		}
	}
}

// flood starts programs as fast as the machine can and prints how many events
// a second that is, how many were lost, and what the sensor used meanwhile.
func flood(binary, dir string, count int) error {
	fmt.Print("\n| Programs at a time | Programs started each second | Events | Lost | Processor time of the sensor, of one processor | Most memory |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, workers := range []int{1, runtime.NumCPU(), 4 * runtime.NumCPU(), 32 * runtime.NumCPU()} {
		s, err := start(binary, dir)
		if err != nil {
			return err
		}
		before, err := s.last()
		if err != nil {
			return err
		}
		w := &workload{run: func() error { return programs(count, workers) }}
		seconds, err := timed(w)
		if err != nil {
			return err
		}
		r, err := s.stop()
		if err != nil {
			return err
		}
		fmt.Printf("| %d | %.0f | %d | %d | %.0f %% | %.0f MiB |\n", workers, float64(count)/seconds, r.Events-before.Events, r.Lost,
			100*(r.CPU-before.CPU)/seconds, math.Ceil(float64(r.MaxMemory)/(1<<20)))
	}
	return nil
}

// stats turns on the count of the time of each program, which has a cost of
// its own, or off.
func stats(on string) error {
	return os.WriteFile("/proc/sys/kernel/bpf_stats_enabled", []byte(on), 0o600)
}

// bench does all of the measurements.
func bench(binary string, rounds, count, files int) error {
	dir, err := os.MkdirTemp("", "shellwatch-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir) //nolint:errcheck // the machine is thrown away
	build, err := compile(dir, files)
	if err != nil {
		return err
	}
	var uts syscall.Utsname
	_ = syscall.Uname(&uts)
	var release strings.Builder
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		release.WriteByte(byte(c)) //nolint:gosec // the kernel writes ASCII
	}
	fmt.Printf("Kernel %s, %d processors, %d rounds.\n\n", release.String(), runtime.NumCPU(), rounds)
	fmt.Print("| Work | Without | With | Difference (half of the rounds) | Added | Events lost in the last round |\n| --- | --- | --- | --- | --- | --- |\n")
	list := []workload{
		{fmt.Sprintf("%d programs that do nothing, one after another", count), count, "program", func() error { return programs(count, 1) }},
		{fmt.Sprintf("%d small files of C compiled with make", files), files, "file", build},
	}
	if err := stats("0"); err != nil {
		return err
	}
	for i := range list {
		if _, err := measure(&list[i], rounds, binary, dir); err != nil {
			return err
		}
	}
	if err := flood(binary, dir, 2*count); err != nil {
		return err
	}
	if err := stats("1"); err != nil {
		return err
	}
	defer stats("0") //nolint:errcheck // the machine is thrown away
	s, err := start(binary, dir)
	if err != nil {
		return err
	}
	if err := programs(count, 1); err != nil {
		return err
	}
	r, err := s.stop()
	if err != nil {
		return err
	}
	costs(&r)
	return nil
}

func main() {
	binary := flag.String("shellwatch", "bin/shellwatch", "the sensor to measure")
	rounds := flag.Int("rounds", 10, "how many times each work is done with the sensor and without it")
	count := flag.Int("programs", 3000, "how many programs one round starts")
	files := flag.Int("files", 60, "how many files one round compiles")
	flag.Parse()
	if err := bench(*binary, *rounds, *count, *files); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
