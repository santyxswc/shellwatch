/*
 * @file refused_test.go
 * @brief Tests of the kind of event of an execution that was refused.
 * @author Santiago Caicedo
 */

package domain

import "testing"

func TestTheKindOfARefusalHasAName(t *testing.T) {
	if got := KindRefused.String(); got != "refused" {
		t.Errorf("String() = %q, want refused", got)
	}
	if got, ok := ParseKind("refused"); !ok || got != KindRefused {
		t.Errorf("ParseKind(refused) = %v, %t", got, ok)
	}
}
