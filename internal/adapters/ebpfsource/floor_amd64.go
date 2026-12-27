//go:build linux && amd64

/*
 * @file floor_amd64.go
 * @brief On x86-64 every kernel the sensor supports can attach a program to a kernel function.
 * @author Santiago Caicedo
 */

package ebpfsource

// attachFloor is empty: x86-64 has had what it takes since before the oldest
// kernel that is supported, and what such a kernel answers is shown as it is.
var attachFloor = floor{}
