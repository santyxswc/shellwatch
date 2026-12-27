/*
 * @file pod_test.go
 * @brief Tests of what a finding says about the pod of Kubernetes that the process runs in, checked against
 *        the schema.
 * @author Santiago Caicedo
 */

package ocsf

import (
	"bytes"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/app/proctable"
)

// podUID is the uid of the pod of the tests.
const podUID = "0a1b2c3d-1111-2222-3333-444455556666"

// finding returns what the writer writes for an alert, after checking it
// against the schema.
func finding(t *testing.T, a detect.Alert) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := NewWriter(&buf, origin()).Alert(a); err != nil {
		t.Fatalf("Alert: %v", err)
	}
	return valid(t, buf.Bytes())
}

func TestAFindingInAPodNamesThePodAndTheContainer(t *testing.T) {
	a := directShell()
	a.Pod = proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d", Container: "app"}
	expect(t, finding(t, a), map[string]string{
		"evidences.0.container": `{"name":"app","orchestrator":"kubernetes","pod_uuid":"` + podUID + `","uid":"3f2a9c1d3f2a"}`,
		"unmapped.orchestrator": `{"namespace":"shop","resource":{"name":"web-7c9d"}}`,
	})
}

func TestAFindingInAPodThatTheNodeDidNotNameHasItsUIDAlone(t *testing.T) {
	a := directShell()
	a.Pod = proctable.Pod{UID: podUID}
	expect(t, finding(t, a), map[string]string{
		"evidences.0.container": `{"orchestrator":"kubernetes","pod_uuid":"` + podUID + `","uid":"3f2a9c1d3f2a"}`,
		"unmapped.orchestrator": `null`,
	})
}

func TestAFindingInAPodAndInNoContainer(t *testing.T) {
	a := directShell()
	a.Container = ""
	a.Pod = proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d"}
	expect(t, finding(t, a), map[string]string{
		// The schema wants the id or the name of a container, and there is none.
		"evidences.0.container": `null`,
		"unmapped.orchestrator": `{"namespace":"shop","resource":{"id":"` + podUID + `","name":"web-7c9d"}}`,
	})
}

func TestAFindingOutsideAPodSaysNothingOfOne(t *testing.T) {
	expect(t, finding(t, directShell()), map[string]string{
		"evidences.0.container": `{"uid":"3f2a9c1d3f2a"}`,
		"unmapped.orchestrator": `null`,
	})
}
