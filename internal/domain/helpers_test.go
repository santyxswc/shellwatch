/*
 * @file helpers_test.go
 * @brief Tests of what the rules of programs and helpers read: the kind of the event of helpers and the capabilities that are asked about by name.
 * @author Santiago Caicedo
 */

package domain

import "testing"

func TestTheKindOfAHelpersEventRoundTripsThroughItsName(t *testing.T) {
	if got := KindHelpers.String(); got != "helpers" {
		t.Errorf("String() = %q, want helpers", got)
	}
	if got, ok := ParseKind("helpers"); !ok || got != KindHelpers {
		t.Errorf("ParseKind(helpers) = %v, %t", got, ok)
	}
	if ModeGroupWritable != 0o020 {
		t.Errorf("ModeGroupWritable = %#o", ModeGroupWritable)
	}
}

func TestTheNamedCapabilitiesHaveTheNumbersOfTheirNames(t *testing.T) {
	for c, want := range map[Capability]string{
		CapChown: "cap_chown", CapDACOverride: "cap_dac_override", CapDACReadSearch: "cap_dac_read_search",
		CapFOwner: "cap_fowner", CapSetGID: "cap_setgid", CapSetUID: "cap_setuid", CapSysModule: "cap_sys_module",
		CapSysRawIO: "cap_sys_rawio", CapSysPtrace: "cap_sys_ptrace", CapSysAdmin: "cap_sys_admin",
		CapMknod: "cap_mknod", CapSetFCap: "cap_setfcap",
	} {
		if got := c.String(); got != want {
			t.Errorf("Capability(%d) = %q, want %q", uint8(c), got, want)
		}
	}
}
