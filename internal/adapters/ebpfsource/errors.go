/*
 * @file errors.go
 * @brief Errors of the kernel event source that callers can test for on every platform.
 * @author Santiago Caicedo
 */

// Package ebpfsource is the event source backed by the kernel: it loads the
// eBPF programs, attaches them and decodes what they push into the ring buffer.
package ebpfsource

import "errors"

// ErrPrivileges is returned when the kernel refuses to load the programs
// because the process lacks the capabilities to do so.
var ErrPrivileges = errors.New("loading eBPF programs needs CAP_BPF and CAP_PERFMON, or root")

// ErrUnsupported is returned on platforms the kernel programs are not built for.
var ErrUnsupported = errors.New("the kernel event source is only available on linux/amd64")
