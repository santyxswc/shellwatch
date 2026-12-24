/*
 * @file descriptor_local_test.go
 * @brief Tests of which sockets cannot reach another machine.
 * @author Santiago Caicedo
 */

package domain

import (
	"net/netip"
	"testing"
)

func TestLocalOnly(t *testing.T) {
	at := netip.MustParseAddrPort
	tests := []struct {
		name string
		sock Socket
		want bool
	}{
		{"the DNS of Docker", Socket{Family: AFInet, Type: SockDgram, Local: at("127.0.0.11:40299")}, true},
		{"IPv6", Socket{Family: AFInet6, Type: SockDgram, Local: at("[::1]:53")}, true},
		{"IPv4 inside IPv6", Socket{Family: AFInet6, Type: SockDgram, Local: at("[::ffff:127.0.0.1]:53")}, true},
		{"any address", Socket{Family: AFInet, Type: SockDgram, Local: at("0.0.0.0:53")}, false},
		{"another address", Socket{Family: AFInet, Type: SockDgram, Local: at("192.0.2.1:53")}, false},
		{"with a remote end", Socket{Family: AFInet, Type: SockDgram, Local: at("127.0.0.1:53"), Remote: at("127.0.0.1:9")}, false},
		{"TCP that may connect yet", Socket{Family: AFInet, Type: SockStream, Local: at("127.0.0.1:53")}, false},
		{"nothing known", Socket{Family: AFInet, Type: SockDgram}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.sock.LocalOnly(); got != tt.want {
				t.Errorf("LocalOnly() = %v, want %v", got, tt.want)
			}
		})
	}
}
