/*
 * @file code_test.go
 * @brief Tests of the event of code that a process is going to run: the name of its kind and the bit of the
 *        mode that lets every user write.
 * @author Santiago Caicedo
 */

package domain

import "testing"

func TestTheKindOfACodeEventRoundTripsThroughItsName(t *testing.T) {
	if got := KindCode.String(); got != "code" {
		t.Errorf("String() = %q, want code", got)
	}
	if got, ok := ParseKind("code"); !ok || got != KindCode {
		t.Errorf("ParseKind(code) = %v, %t", got, ok)
	}
}

func TestTheBitThatLetsEveryUserWriteIsTheOneOfOthers(t *testing.T) {
	if ModeWorldWritable != 0o002 {
		t.Errorf("ModeWorldWritable = %#o, want 02", ModeWorldWritable)
	}
}
