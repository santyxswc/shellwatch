/*
 * @file creds_test.go
 * @brief Tests of the capabilities of a set of credentials: their names, the operations on a set of them and
 *        the name of the kind of event that carries them.
 * @author Santiago Caicedo
 */

package domain

import (
	"slices"
	"testing"
)

func TestCapabilitiesAreNamedAsTheManualListsThem(t *testing.T) {
	tests := []struct {
		capability Capability
		want       string
	}{
		{0, "cap_chown"},
		{CapSetGID, "cap_setgid"},
		{CapSetUID, "cap_setuid"},
		{21, "cap_sys_admin"},
		{38, "cap_perfmon"},
		{39, "cap_bpf"},
		{40, "cap_checkpoint_restore"},
		// Numbers this build does not know.
		{41, "cap_41"},
		{63, "cap_63"},
		{64, "cap_64"},
		{255, "cap_255"},
	}
	for _, tt := range tests {
		if got := tt.capability.String(); got != tt.want {
			t.Errorf("Capability(%d) = %q, want %q", uint8(tt.capability), got, tt.want)
		}
	}
}

func TestASetOfCapabilitiesHasWhatItsBitsSay(t *testing.T) {
	set := CapSet(1<<0 | 1<<7 | 1<<63)
	for c, want := range map[Capability]bool{
		0: true, 7: true, 63: true,
		1: false, 6: false, 62: false,
		// There is no bit for these, whatever the set holds.
		64: false, 71: false, 128: false, 255: false,
	} {
		if got := set.Has(c); got != want {
			t.Errorf("Has(%d) = %t, want %t", uint8(c), got, want)
		}
		if got := (^CapSet(0)).Has(c); got != (c < 64) {
			t.Errorf("a full set: Has(%d) = %t", uint8(c), got)
		}
	}
}

func TestWithoutCountsAndListsWhatIsLeft(t *testing.T) {
	tests := []struct {
		name       string
		set, other CapSet
		want       []Capability
	}{
		{name: "nothing", want: []Capability{}},
		{name: "nothing taken", set: 1<<7 | 1<<6, want: []Capability{6, 7}},
		{name: "one taken", set: 1<<7 | 1<<6, other: 1 << 6, want: []Capability{7}},
		{name: "all taken", set: 1 << 7, other: ^CapSet(0), want: []Capability{}},
		{name: "more taken than held", set: 1 << 1, other: 1<<1 | 1<<2, want: []Capability{}},
		{name: "the lowest and the highest bit", set: 1<<63 | 1, want: []Capability{0, 63}},
		{name: "the highest bit alone", set: 1 << 63, want: []Capability{63}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.set.Without(tt.other)
			if list := got.List(); !slices.Equal(list, tt.want) || list == nil {
				t.Errorf("List() = %v, want %v", list, tt.want)
			}
			if got.Len() != len(tt.want) {
				t.Errorf("Len() = %d, want %d", got.Len(), len(tt.want))
			}
		})
	}
	if got := (^CapSet(0)).Len(); got != 64 {
		t.Errorf("Len() of a full set = %d, want 64", got)
	}
}

func TestTheKindOfACredentialsEventRoundTripsThroughItsName(t *testing.T) {
	if got := KindCreds.String(); got != "creds" {
		t.Errorf("String() = %q, want creds", got)
	}
	if got, ok := ParseKind("creds"); !ok || got != KindCreds {
		t.Errorf("ParseKind(creds) = %v, %t", got, ok)
	}
}

func TestWhatAChangeGainsIsWhatTheMachineHadNotPermitted(t *testing.T) {
	// cred returns credentials at a depth of user namespaces with the sets given.
	cred := func(level uint32, effective, permitted CapSet) Cred {
		return Cred{UserNSLevel: level, Effective: effective, Permitted: permitted}
	}
	full := ^CapSet(0)
	tests := []struct {
		name     string
		old, new Cred
		want     CapSet
	}{
		{name: "nothing at all"},
		{name: "new ones, effective or permitted", new: cred(0, 1, 2), want: 3},
		{name: "those already permitted", old: cred(0, 0, 3), new: cred(0, 3, 3)},
		{name: "only what was not permitted", old: cred(0, 0, 1), new: cred(0, 3, 5), want: 6},
		{name: "one that was only effective before", old: cred(0, 1, 0), new: cred(0, 1, 1), want: 1},
		{name: "given up", old: cred(0, full, full)},
		{
			name: "what an execution keeps or may give is not held",
			new:  Cred{Inheritable: full, Bounding: full, Ambient: full},
		},
		{name: "into a namespace of its own", new: cred(1, full, full)},
		{name: "from one namespace of its own to a deeper one", old: cred(1, 1, 1), new: cred(2, full, full)},
		{name: "up, but not to the initial one", old: cred(2, 0, 0), new: cred(1, full, full)},
		{name: "out of its namespace, everything counts", old: cred(1, full, full), new: cred(0, 1, 6), want: 7},
		{name: "out from two deep", old: cred(2, 7, 7), new: cred(0, 7, 7), want: 7},
		{name: "out of its namespace with nothing", old: cred(1, full, full), new: cred(0, 0, 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Creds{Old: tt.old, New: tt.new}
			if got := c.Gained(); got != tt.want {
				t.Errorf("Gained() = %#x, want %#x", uint64(got), uint64(tt.want))
			}
		})
	}
}
