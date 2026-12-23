/*
 * @file holding_test.go
 * @brief Tests of what a held file says about itself.
 * @author Santiago Caicedo
 */

package domain

import "testing"

func TestHoldingSaysWhatItWasOpenedFor(t *testing.T) {
	tests := []struct {
		name          string
		flags         uint32
		reads, writes bool
	}{
		{name: "read only", flags: 0o0, reads: true},
		{name: "write only", flags: 0o1, writes: true},
		{name: "both", flags: 0o2, reads: true, writes: true},
		{name: "read only, not blocking", flags: 0o4000, reads: true},
		{name: "write only, close on exec", flags: 0o2000001, writes: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := Holding{Descriptor: Descriptor{Flags: tt.flags}}
			if h.Reads() != tt.reads || h.Writes() != tt.writes {
				t.Errorf("flags %#o: reads %t and writes %t, want %t and %t", tt.flags, h.Reads(), h.Writes(), tt.reads, tt.writes)
			}
		})
	}
}
