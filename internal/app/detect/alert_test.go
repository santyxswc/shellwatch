/*
 * @file alert_test.go
 * @brief Tests of the names of severities and changes and of the description of the rules.
 * @author Santiago Caicedo
 */

package detect

import (
	"reflect"
	"testing"
)

func TestSeveritiesHaveNamesInRisingOrder(t *testing.T) {
	tests := []struct {
		severity Severity
		want     string
	}{
		{0, "unknown"},
		{SeverityLow, "low"},
		{SeverityMedium, "medium"},
		{SeverityHigh, "high"},
		{SeverityCritical, "critical"},
		{SeverityCritical + 1, "unknown"},
		{255, "unknown"},
	}
	for _, tt := range tests {
		if got := tt.severity.String(); got != tt.want {
			t.Errorf("Severity(%d).String() = %q, want %q", uint8(tt.severity), got, tt.want)
		}
	}
	if SeverityLow >= SeverityMedium || SeverityMedium >= SeverityHigh || SeverityHigh >= SeverityCritical {
		t.Error("the severities do not rise from low to critical")
	}
}

func TestChangesHaveNames(t *testing.T) {
	tests := []struct {
		change Change
		want   string
	}{
		{0, "unknown"},
		{Opened, "opened"},
		{Escalated, "escalated"},
		{Repeated, "repeated"}, {Located, "located"},
		{Located, "located"},
		{Refused, "refused"},
		{Refused + 1, "unknown"},
		{255, "unknown"},
	}
	for _, tt := range tests {
		if got := tt.change.String(); got != tt.want {
			t.Errorf("Change(%d).String() = %q, want %q", uint8(tt.change), got, tt.want)
		}
	}
}

func TestRulesDescribeThemselves(t *testing.T) {
	tests := []struct {
		rule Rule
		want RuleInfo
	}{
		{DirectShell, RuleInfo{
			Name:       "direct-shell",
			Summary:    "Standard input, output or error of a process is a network socket.",
			Techniques: []string{"T1059.004"},
		}},
		{"R999", RuleInfo{}},
		{"r1", RuleInfo{}},
		{"", RuleInfo{}},
	}
	for _, tt := range tests {
		if got := tt.rule.Info(); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Rule(%q).Info() = %+v, want %+v", tt.rule, got, tt.want)
		}
	}
}
