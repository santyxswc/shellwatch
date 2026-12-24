/*
 * @file notify_linux.go
 * @brief Tells the service manager that the sensor is watching.
 * @author Santiago Caicedo
 */

// Package systemd talks to the service manager that started the process, if
// there is one.
package systemd

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// socketEnv names the socket on which the service manager wants to be told.
const socketEnv = "NOTIFY_SOCKET"

// Ready says that the process has started and does its work now. It does
// nothing when nobody asked to be told.
//
// The package net has all of this, and brings the C library into the binary on
// some systems. With it a program cannot give up its privileges.
func Ready() error {
	name := os.Getenv(socketEnv)
	if name == "" {
		return nil
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("notify the service manager: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // nothing is left to be written
	// A name that starts with "@" is one without a file. unix knows it too.
	if err := unix.Sendto(fd, []byte("READY=1"), unix.MSG_NOSIGNAL, &unix.SockaddrUnix{Name: name}); err != nil {
		return fmt.Errorf("notify the service manager: %w", err)
	}
	return nil
}
