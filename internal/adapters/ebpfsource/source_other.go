//go:build !(linux && (amd64 || arm64))

/*
 * @file source_other.go
 * @brief Stand-in for platforms the kernel programs are not built for, so the rest of the module still compiles.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"context"

	"github.com/santyxswc/shellwatch/internal/app"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Options tunes the kernel side before it is loaded.
type Options struct {
	RingBytes  uint32
	CgroupRoot string
	Block      *Block
}

// Block is what the kernel side decides a refusal with.
type Block struct {
	Shells   []string
	Excepted []domain.FileID
}

// Source is the live event source. On this platform it cannot be opened.
type Source struct{}

// Open always fails with ErrUnsupported on this platform.
func Open(Options) (*Source, error) {
	return nil, ErrUnsupported
}

// Next always fails with ErrUnsupported on this platform.
func (*Source) Next(context.Context) (domain.Event, error) {
	return domain.Event{}, ErrUnsupported
}

// Metrics always fails with ErrUnsupported on this platform.
func (*Source) Metrics() (app.SourceMetrics, error) {
	return app.SourceMetrics{}, ErrUnsupported
}

// GiveUpPrivileges always fails with ErrUnsupported on this platform.
func (*Source) GiveUpPrivileges() error {
	return ErrUnsupported
}

// Ask does nothing on this platform.
func (*Source) Ask(domain.Question) {}

// Unasked is always zero on this platform.
func (*Source) Unasked() uint64 {
	return 0
}

// Lost always fails with ErrUnsupported on this platform.
func (*Source) Lost() (map[domain.Kind]uint64, error) {
	return nil, ErrUnsupported
}

// Undecodable is always zero on this platform.
func (*Source) Undecodable() uint64 {
	return 0
}

// Close does nothing on this platform.
func (*Source) Close() error {
	return nil
}
