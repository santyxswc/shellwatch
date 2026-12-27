/*
 * @file attack.go
 * @brief The names of the techniques of MITRE ATT&CK that the rules stand for, and the tactic of each.
 * @author Santiago Caicedo
 */

package ocsf

import "strings"

// attack is one technique of MITRE ATT&CK with the tactic that it serves. A
// technique that is a part of another is the sub-technique, and the other one
// the technique.
type attack struct {
	Tactic       *named `json:"tactic,omitempty"`
	Technique    named  `json:"technique"`
	SubTechnique *named `json:"sub_technique,omitempty"`
}

// named is the id of a tactic or of a technique, and its name when it is
// known.
type named struct {
	UID  string `json:"uid"`
	Name string `json:"name,omitempty"`
}

// The tactics that the rules give evidence of.
var (
	execution           = named{UID: "TA0002", Name: "Execution"}
	persistence         = named{UID: "TA0003", Name: "Persistence"}
	privilegeEscalation = named{UID: "TA0004", Name: "Privilege Escalation"}
	stealth             = named{UID: "TA0005", Name: "Stealth"}
)

// techniques are the names of the techniques that a rule can have, and of the
// ones that they are a part of. The schema wants the name and the tactic next
// to the id, and a rule has the id only. A technique can serve several
// tactics. The one here is the one that the rules are about.
var techniques = map[string]struct {
	name   string
	tactic *named
}{
	"T1014":     {name: "Rootkit", tactic: &stealth},
	"T1059":     {name: "Command and Scripting Interpreter", tactic: &execution},
	"T1059.004": {name: "Unix Shell", tactic: &execution},
	"T1068":     {name: "Exploitation for Privilege Escalation", tactic: &privilegeEscalation},
	"T1070":     {name: "Indicator Removal", tactic: &stealth},
	"T1070.004": {name: "File Deletion", tactic: &stealth},
	"T1098":     {name: "Account Manipulation", tactic: &persistence},
	"T1136":     {name: "Create Account", tactic: &persistence},
	"T1136.001": {name: "Local Account", tactic: &persistence},
	"T1547":     {name: "Boot or Logon Autostart Execution", tactic: &persistence},
	"T1547.006": {name: "Kernel Modules and Extensions", tactic: &persistence},
	"T1548":     {name: "Abuse Elevation Control Mechanism", tactic: &privilegeEscalation},
	"T1548.001": {name: "Setuid and Setgid", tactic: &privilegeEscalation},
	"T1548.003": {name: "Sudo and Sudo Caching", tactic: &privilegeEscalation},
	"T1574":     {name: "Hijack Execution Flow", tactic: &privilegeEscalation},
	"T1611":     {name: "Escape to Host", tactic: &privilegeEscalation},
	"T1620":     {name: "Reflective Code Loading", tactic: &stealth},
}

// attacksOf returns the techniques of a rule. One that is not in the table is
// written with its id alone.
func attacksOf(ids []string) []attack {
	var out []attack
	for _, id := range ids {
		whole, _, isPart := strings.Cut(id, ".")
		a := attack{Tactic: techniques[id].tactic, Technique: named{UID: whole, Name: techniques[whole].name}}
		if isPart {
			a.SubTechnique = &named{UID: id, Name: techniques[id].name}
		}
		out = append(out, a)
	}
	return out
}
