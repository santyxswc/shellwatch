//go:build linux && (amd64 || arm64)

/*
 * @file privileges_test.go
 * @brief Tests of which capabilities are kept after the start on each version of the kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWhichCapabilitiesAreNeededAfterTheStart(t *testing.T) {
	bpf := []int{unix.CAP_BPF}
	tests := []struct {
		release string
		want    []int // none when nil
	}{
		{release: "5.15.0", want: bpf},
		{release: "5.19.0", want: bpf},
		{release: "6.0.19", want: bpf},
		{release: "6.1.0"},
		{release: "6.12.4-arch1-1"},
		{release: "7.3.9-arch1-1"},
		{release: "10.2"},
		// When it cannot be told, the capability is kept.
		{release: "", want: bpf},
		{release: "garbage", want: bpf},
		{release: "7", want: bpf},
		{release: "7.x", want: bpf},
		{release: "v7.3", want: bpf},
	}
	for _, tt := range tests {
		if got := neededAfterStart(tt.release); !slices.Equal(got, tt.want) {
			t.Errorf("neededAfterStart(%q) = %v, want %v", tt.release, got, tt.want)
		}
	}
}
