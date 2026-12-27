//go:build linux && (amd64 || arm64)

/*
 * @file metrics.go
 * @brief What the source knows about itself: what it lost and what its programs cost.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"fmt"
	"reflect"

	"github.com/cilium/ebpf"

	"github.com/santyxswc/shellwatch/internal/app"
)

// Metrics returns what the source has lost and what each of its programs has
// cost. It needs no privilege that the source does not keep.
func (s *Source) Metrics() (app.SourceMetrics, error) {
	lost, err := s.Lost()
	if err != nil {
		return app.SourceMetrics{}, err
	}
	m := app.SourceMetrics{Lost: lost, Undecodable: s.undecodable, Unasked: s.unasked}
	programs := reflect.ValueOf(s.objs.shellwatchPrograms)
	for i := range programs.NumField() {
		name := programs.Type().Field(i).Tag.Get("ebpf")
		prog, ok := programs.Field(i).Interface().(*ebpf.Program)
		if !ok || prog == nil {
			continue
		}
		stats, err := prog.Stats()
		if err != nil {
			return app.SourceMetrics{}, fmt.Errorf("read the cost of %s: %w", name, err)
		}
		m.Programs = append(m.Programs, app.ProgramCost{
			Name: name, Runs: stats.RunCount, Time: stats.Runtime, Skipped: stats.RecursionMisses,
		})
	}
	return m, nil
}
