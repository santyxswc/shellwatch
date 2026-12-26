/*
 * @file pod_test.go
 * @brief Tests of what an alert says about the pod of Kubernetes that the process runs in.
 * @author Santiago Caicedo
 */

package ecs

import (
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
)

// podUID is the uid of the pod of the tests.
const podUID = "0a1b2c3d-1111-2222-3333-444455556666"

func TestAnAlertInAPodNamesThePodAndTheContainer(t *testing.T) {
	a := directShell()
	a.Pod = proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d", Container: "app"}
	expect(t, written(t, origin(), a), map[string]string{
		"container":    `{"id":"3f2a9c1d3f2a","name":"app"}`,
		"orchestrator": `{"namespace":"shop","resource":{"id":"` + podUID + `","name":"web-7c9d","type":"pod"},"type":"kubernetes"}`,
	})
}

func TestAnAlertInAPodThatTheNodeDidNotNameHasItsUIDAlone(t *testing.T) {
	a := directShell()
	a.Pod = proctable.Pod{UID: podUID}
	expect(t, written(t, origin(), a), map[string]string{
		"container":    `{"id":"3f2a9c1d3f2a"}`,
		"orchestrator": `{"resource":{"id":"` + podUID + `","type":"pod"},"type":"kubernetes"}`,
	})
}

func TestAnAlertInAPodAndInNoContainer(t *testing.T) {
	a := directShell()
	a.Container = ""
	a.Pod = proctable.Pod{UID: podUID, Namespace: "shop", Name: "web-7c9d"}
	expect(t, written(t, origin(), a), map[string]string{
		"container":    `null`,
		"orchestrator": `{"namespace":"shop","resource":{"id":"` + podUID + `","name":"web-7c9d","type":"pod"},"type":"kubernetes"}`,
	})
}

func TestAnAlertOutsideAPodSaysNothingOfOne(t *testing.T) {
	expect(t, written(t, origin(), directShell()), map[string]string{
		"container":    `{"id":"3f2a9c1d3f2a"}`,
		"orchestrator": `null`,
	})
}
