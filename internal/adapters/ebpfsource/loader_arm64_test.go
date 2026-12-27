//go:build linux && arm64

/*
 * @file loader_arm64_test.go
 * @brief Where the dynamic loader is on arm64, for the tests that execute it.
 * @author Santiago Caicedo
 */

package ebpfsource

// loader is the dynamic loader of this architecture.
const loader = "/lib/ld-linux-aarch64.so.1"
