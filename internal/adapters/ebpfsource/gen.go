/*
 * @file gen.go
 * @brief Build recipe of the kernel object: compiles bpf/shellwatch.bpf.c and generates its Go bindings.
 * @author Santiago Caicedo
 */

package ebpfsource

// The generated object and bindings are committed, so building shellwatch needs
// no C compiler. Regenerate with `make generate`, which runs this inside the
// pinned builder image; CI fails if the committed files differ from its output.
//
//go:generate go tool bpf2go -tags linux -target amd64 -cc clang -strip llvm-strip -cflags "-O2 -g -Wall -Werror -mcpu=v3" -type sw_exec_event shellwatch ../../../bpf/shellwatch.bpf.c -- -I../../../bpf/include -I../../../bpf/vmlinux/x86
