//go:build linux && amd64

/*
 * @file loader_amd64_test.go
 * @brief Where the dynamic loader is on x86-64, for the tests that execute it.
 * @author Santiago Caicedo
 */

package ebpfsource

// loader is the dynamic loader of this architecture.
const loader = "/lib64/ld-linux-x86-64.so.2"
