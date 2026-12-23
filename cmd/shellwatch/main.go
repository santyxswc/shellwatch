/*
 * @file main.go
 * @brief Entry point: wires process signals to the command line and exits with its status code.
 * @author Santiago Caicedo
 */

// Command shellwatch is a runtime security sensor for Linux built on eBPF.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, liveDeps())
	stop()
	os.Exit(code)
}
