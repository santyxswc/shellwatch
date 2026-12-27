//go:build linux && arm64

/*
 * @file floor_arm64.go
 * @brief On arm64 a program can be attached to a kernel function only since Linux 6.4, and only on a kernel
 *        that was built for it.
 * @author Santiago Caicedo
 */

package ebpfsource

// attachFloor is Linux 6.4. The trampolines that fentry and fexit programs run
// from exist on arm64 since 6.0, but until 6.4 they could be put only on
// other BPF programs: a function of the kernel is patched through ftrace, and
// ftrace learned to call a trampoline directly on arm64 in 6.4. See
// docs/adr/0029-arm64-from-the-first-kernel-that-attaches-to-a-function.md.
var attachFloor = floor{major: 6, minor: 4, needs: "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS"}
