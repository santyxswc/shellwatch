/*
 * @file pods_test.go
 * @brief Tests that the node is asked about a pod once, that the names come before the event that needs them,
 *        and what is remembered and for how long.
 * @author Santiago Caicedo
 */

package app

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/santyxswc/shellwatch/internal/app/proctable"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// Two pods and the ids of their containers.
const (
	webUID = "0a1b2c3d-1111-2222-3333-444455556666"
	dbUID  = "ffffffff-1111-2222-3333-444455556666"
)

var (
	appID   = strings.Repeat("a", 64)
	pauseID = strings.Repeat("b", 64)
)

// node is a made-up node: the pods it has, the names of their containers, and
// how many times it was asked.
type node struct {
	pods       map[string][2]string
	containers map[string]string
	podAsks    int
	nameAsks   int
}

// Pod answers for the pods that the node has.
func (n *node) Pod(uid string) (namespace, name string, found bool) {
	n.podAsks++
	names, found := n.pods[uid]
	return names[0], names[1], found
}

// Container answers for the containers that the node has.
func (n *node) Container(_, _, _, containerID string) (string, bool) {
	n.nameAsks++
	name, found := n.containers[containerID]
	return name, found
}

// podGroup returns the event of the control group of a container of a pod.
func podGroup(id uint64, uid, containerID string) domain.Event {
	path := "/kubepods/burstable/pod" + uid
	if containerID != "" {
		path += "/" + containerID
	}
	return domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: id, Path: path}}
}

// execIn returns the execution of a program by a process in a control group,
// a number of seconds after the machine started.
func execIn(pid uint32, cgroup uint64, seconds int) domain.Event {
	return domain.Event{
		Kind: domain.KindExec, BootNs: uint64(time.Duration(seconds) * time.Second), Time: time.Unix(int64(seconds), 0),
		Exec: &domain.Exec{Process: domain.Process{Key: domain.ProcKey{PID: pid, StartNs: 1}, CgroupID: cgroup}, Filename: "/bin/sh"},
	}
}

// pipeline is a table, a PodNamer over a node, and what came out of it.
type pipeline struct {
	table *proctable.Table
	sink  EventSink
	// out is every event that reached the end, as "kind" or "pod namespace/name/container".
	out []string
}

// newPipeline returns a pipeline over a node.
func newPipeline(n PodDirectory) *pipeline {
	p := &pipeline{table: proctable.New(proctable.Options{})}
	p.sink = NewTracker(p.table, NewPodNamer(p.table, p.table.Apply, n, sinkFunc(func(ev domain.Event) error {
		if ev.Kind == domain.KindPod {
			p.out = append(p.out, fmt.Sprintf("pod %d %s/%s/%s", ev.Pod.CgroupID, ev.Pod.Namespace, ev.Pod.Name, ev.Pod.Container))
			return nil
		}
		p.out = append(p.out, ev.Kind.String())
		return nil
	})))
	return p
}

// emit sends events through the pipeline.
func (p *pipeline) emit(t *testing.T, events ...domain.Event) {
	t.Helper()
	for _, ev := range events {
		if err := p.sink.Emit(ev); err != nil {
			t.Fatalf("Emit: %v", err)
		}
	}
}

func TestTheNamesOfAPodComeBeforeTheFirstEventOfAProcessInIt(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{appID: "app"}}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, appID), execIn(42, 7, 10))

	if want := []string{"cgroup", "pod 7 shop/web-0/app", "exec"}; !reflect.DeepEqual(p.out, want) {
		t.Errorf("events %q, want %q", p.out, want)
	}
	entry, _ := p.table.Get(domain.ProcKey{PID: 42, StartNs: 1})
	if want := (proctable.Pod{UID: webUID, Namespace: "shop", Name: "web-0", Container: "app"}); entry.Pod != want {
		t.Errorf("the table has pod %+v, want %+v", entry.Pod, want)
	}
}

func TestTheEventOfThePodHasTheTimeOfTheOneThatAsked(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{appID: "app"}}
	table := proctable.New(proctable.Options{})
	var pod domain.Event
	sink := NewTracker(table, NewPodNamer(table, table.Apply, n, sinkFunc(func(ev domain.Event) error {
		if ev.Kind == domain.KindPod {
			pod = ev
		}
		return nil
	})))
	exec := execIn(42, 7, 10)
	for _, ev := range []domain.Event{podGroup(7, webUID, appID), exec} {
		if err := sink.Emit(ev); err != nil {
			t.Fatal(err)
		}
	}
	if pod.BootNs != exec.BootNs || !pod.Time.Equal(exec.Time) {
		t.Errorf("the pod event is of %d, %v; want %d, %v", pod.BootNs, pod.Time, exec.BootNs, exec.Time)
	}
	if want := (domain.Pod{CgroupID: 7, UID: webUID, Namespace: "shop", Name: "web-0", Container: "app"}); *pod.Pod != want {
		t.Errorf("the pod event says %+v, want %+v", *pod.Pod, want)
	}
}

func TestTheNodeIsAskedOnceForAGroupAndOnceForAPod(t *testing.T) {
	n := &node{
		pods:       map[string][2]string{webUID: {"shop", "web-0"}},
		containers: map[string]string{appID: "app", pauseID: "side"},
	}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, appID), podGroup(8, webUID, pauseID))
	for i := range 100 {
		p.emit(t, execIn(uint32(100+i), 7, 10+i))
	}
	if n.podAsks != 1 || n.nameAsks != 1 {
		t.Errorf("after 100 executions in one container the node was asked %d time(s) for the pod and %d for the container, want 1 and 1", n.podAsks, n.nameAsks)
	}
	// Another container of the same pod: its name is asked, the pod is not.
	p.emit(t, execIn(300, 8, 200))
	if n.podAsks != 1 || n.nameAsks != 2 {
		t.Errorf("after an execution in a second container: %d and %d, want 1 and 2", n.podAsks, n.nameAsks)
	}
	if got := p.out[len(p.out)-2]; got != "pod 8 shop/web-0/side" {
		t.Errorf("the second container was said as %q", got)
	}
}

func TestAProcessOutsideAPodCostsNoQuestion(t *testing.T) {
	n := &node{}
	p := newPipeline(n)
	p.emit(t,
		domain.Event{Kind: domain.KindCgroup, Cgroup: &domain.Cgroup{ID: 7, Path: "/system.slice/docker-" + appID + ".scope"}},
		execIn(42, 7, 10), // a container that is not of a pod
		execIn(43, 9, 10), // a group that is not known
		domain.Event{Kind: domain.KindExit, Exit: &domain.Exit{Proc: domain.ProcKey{PID: 42, StartNs: 1}}},
		domain.Event{Kind: domain.KindLoss, Loss: &domain.Loss{Lost: map[domain.Kind]uint64{domain.KindExec: 1}}},
	)
	if n.podAsks != 0 || n.nameAsks != 0 {
		t.Errorf("the node was asked %d and %d time(s), want never", n.podAsks, n.nameAsks)
	}
	if want := []string{"cgroup", "exec", "exec", "exit", "loss"}; !reflect.DeepEqual(p.out, want) {
		t.Errorf("events %q, want %q", p.out, want)
	}
}

func TestTheNameOfAContainerThatComesLaterIsSaidThen(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{}}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, appID), execIn(42, 7, 10))
	if want := []string{"cgroup", "pod 7 shop/web-0/", "exec"}; !reflect.DeepEqual(p.out, want) {
		t.Fatalf("before the link: events %q, want %q", p.out, want)
	}
	// Too soon to ask again.
	p.emit(t, execIn(43, 7, 10))
	if n.nameAsks != 1 {
		t.Errorf("asked %d time(s) within the same second, want 1", n.nameAsks)
	}
	// The kubelet has made the link by now.
	n.containers[appID] = "app"
	p.emit(t, execIn(44, 7, 11))
	if want := []string{"cgroup", "pod 7 shop/web-0/", "exec", "exec", "pod 7 shop/web-0/app", "exec"}; !reflect.DeepEqual(p.out, want) {
		t.Errorf("after the link: events %q, want %q", p.out, want)
	}
	p.emit(t, execIn(45, 7, 60))
	if n.nameAsks != 2 {
		t.Errorf("asked %d time(s) in all, want 2: there is nothing left to learn", n.nameAsks)
	}
}

func TestAContainerWithNoNameIsAskedAboutFiveTimesAndNoMore(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, pauseID))
	var asked []int
	for second := range 120 {
		before := n.nameAsks
		p.emit(t, execIn(uint32(100+second), 7, second))
		if n.nameAsks != before {
			asked = append(asked, second)
		}
	}
	if want := []int{0, 1, 3, 7, 15}; !reflect.DeepEqual(asked, want) {
		t.Errorf("asked at seconds %v, want %v", asked, want)
	}
	pods := 0
	for _, line := range p.out {
		if strings.HasPrefix(line, "pod ") {
			pods++
		}
	}
	if pods != 1 {
		t.Errorf("the pod was said %d time(s), want once", pods)
	}
}

func TestAPodThatTheNodeDoesNotKnowIsSaidWhenItDoes(t *testing.T) {
	n := &node{pods: map[string][2]string{}, containers: map[string]string{appID: "app"}}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, appID), execIn(42, 7, 10))
	if want := []string{"cgroup", "exec"}; !reflect.DeepEqual(p.out, want) {
		t.Fatalf("events %q, want %q", p.out, want)
	}
	if n.nameAsks != 0 {
		t.Errorf("the container of a pod that is not known was asked about")
	}
	n.pods[webUID] = [2]string{"shop", "web-0"}
	p.emit(t, execIn(43, 7, 12))
	if got := p.out[len(p.out)-2]; got != "pod 7 shop/web-0/app" {
		t.Errorf("once the node knew, the pod was said as %q", got)
	}
}

func TestAProcessOfAPodThatIsInNoContainer(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}}
	p := newPipeline(n)
	p.emit(t, podGroup(7, webUID, ""), execIn(42, 7, 10), execIn(43, 7, 20))
	if want := []string{"cgroup", "pod 7 shop/web-0/", "exec", "exec"}; !reflect.DeepEqual(p.out, want) {
		t.Errorf("events %q, want %q", p.out, want)
	}
	if n.podAsks != 1 || n.nameAsks != 0 {
		t.Errorf("asked %d and %d time(s), want 1 and 0", n.podAsks, n.nameAsks)
	}
}

func TestWhatIsRememberedGoesWithTheGroupAndThePodWithItsLastGroup(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{appID: "app", pauseID: "side"}}
	table := proctable.New(proctable.Options{})
	namer := NewPodNamer(table, table.Apply, n, sinkFunc(func(domain.Event) error { return nil }))
	sink := NewTracker(table, namer)
	emit := func(events ...domain.Event) {
		t.Helper()
		for _, ev := range events {
			if err := sink.Emit(ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	gone := func(id uint64) domain.Event {
		return domain.Event{Kind: domain.KindCgroupGone, CgroupGone: &domain.CgroupGone{ID: id}}
	}
	emit(podGroup(7, webUID, appID), podGroup(8, webUID, pauseID), execIn(42, 7, 10), execIn(43, 8, 10))
	if len(namer.groups) != 2 || len(namer.pods) != 1 {
		t.Fatalf("remembers %d group(s) and %d pod(s), want 2 and 1", len(namer.groups), len(namer.pods))
	}
	emit(gone(7))
	if len(namer.groups) != 1 || len(namer.pods) != 1 {
		t.Errorf("after one group went: %d group(s) and %d pod(s), want 1 and 1", len(namer.groups), len(namer.pods))
	}
	emit(gone(8), gone(8), gone(99))
	if len(namer.groups) != 0 || len(namer.pods) != 0 {
		t.Errorf("after the last group went: %d group(s) and %d pod(s), want none", len(namer.groups), len(namer.pods))
	}
	// A new pod with the same number of group is asked about again.
	emit(podGroup(7, dbUID, appID), execIn(44, 7, 20))
	if n.podAsks != 2 {
		t.Errorf("the node was asked for a pod %d time(s), want 2", n.podAsks)
	}
}

func TestAGroupWhoseIDComesBackForAnotherPodIsAskedAboutAgain(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}, dbUID: {"shop", "db-0"}}, containers: map[string]string{appID: "app"}}
	p := newPipeline(n)
	// The removal of the group was lost.
	p.emit(t, podGroup(7, webUID, appID), execIn(42, 7, 10), podGroup(7, dbUID, appID), execIn(43, 7, 11))
	if got := p.out[len(p.out)-2]; got != "pod 7 shop/db-0/app" {
		t.Errorf("the new pod was said as %q", got)
	}
}

func TestPastItsBoundsTheNamerForgetsAndAsksAgain(t *testing.T) {
	n := &node{pods: map[string][2]string{}}
	table := proctable.New(proctable.Options{MaxCgroups: maxNamedGroups + 8, MaxEntries: maxNamedGroups + 8})
	namer := NewPodNamer(table, table.Apply, n, sinkFunc(func(domain.Event) error { return nil }))
	sink := NewTracker(table, namer)
	for i := range maxNamedPods + 1 {
		uid := fmt.Sprintf("%08x-1111-2222-3333-444455556666", i)
		for _, ev := range []domain.Event{podGroup(uint64(i+1), uid, ""), execIn(uint32(i+1), uint64(i+1), 1)} {
			if err := sink.Emit(ev); err != nil {
				t.Fatal(err)
			}
		}
		if len(namer.pods) > maxNamedPods || len(namer.groups) > maxNamedGroups {
			t.Fatalf("remembers %d pod(s) and %d group(s)", len(namer.pods), len(namer.groups))
		}
	}
	if len(namer.pods) != 1 || len(namer.groups) != 1 {
		t.Errorf("after one pod too many: %d pod(s) and %d group(s), want the last one alone", len(namer.pods), len(namer.groups))
	}
}

func TestPodNamerReturnsTheErrorOfTheNextSink(t *testing.T) {
	n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{appID: "app"}}
	boom := errors.New("boom")
	for _, failOn := range []domain.Kind{domain.KindPod, domain.KindExec} {
		table := proctable.New(proctable.Options{})
		sink := NewTracker(table, NewPodNamer(table, table.Apply, n, sinkFunc(func(ev domain.Event) error {
			if ev.Kind == failOn {
				return boom
			}
			return nil
		})))
		if err := sink.Emit(podGroup(7, webUID, appID)); err != nil {
			t.Fatal(err)
		}
		if err := sink.Emit(execIn(42, 7, 10)); !errors.Is(err, boom) {
			t.Errorf("an error on %s: Emit returned %v", failOn, err)
		}
	}
}

func TestEveryEventAboutAProcessAsks(t *testing.T) {
	proc := domain.Process{Key: domain.ProcKey{PID: 42, StartNs: 1}, CgroupID: 7}
	events := map[string]domain.Event{
		"exec":     {Kind: domain.KindExec, Exec: &domain.Exec{Process: proc}},
		"fork":     {Kind: domain.KindFork, Fork: &domain.Fork{Process: proc}},
		"snapshot": {Kind: domain.KindSnapshot, Snapshot: &domain.Snapshot{Process: proc}},
	}
	for name, ev := range events {
		t.Run(name, func(t *testing.T) {
			n := &node{pods: map[string][2]string{webUID: {"shop", "web-0"}}, containers: map[string]string{appID: "app"}}
			p := newPipeline(n)
			p.emit(t, podGroup(7, webUID, appID), ev)
			if want := []string{"cgroup", "pod 7 shop/web-0/app", name}; !reflect.DeepEqual(p.out, want) {
				t.Errorf("events %q, want %q", p.out, want)
			}
		})
	}
	// A change of credentials, a mapping of code and an execution that was
	// refused are about a process that the table has to know already.
	for name, ev := range map[string]domain.Event{
		"creds":   {Kind: domain.KindCreds, BootNs: uint64(time.Minute), Creds: &domain.Creds{Process: proc}},
		"code":    {Kind: domain.KindCode, BootNs: uint64(time.Minute), Code: &domain.Code{Process: proc}},
		"refused": {Kind: domain.KindRefused, BootNs: uint64(time.Minute), Refused: &domain.Refused{Process: proc}},
	} {
		t.Run(name, func(t *testing.T) {
			n := &node{pods: map[string][2]string{}, containers: map[string]string{appID: "app"}}
			p := newPipeline(n)
			p.emit(t, podGroup(7, webUID, appID), domain.Event{Kind: domain.KindExec, Exec: &domain.Exec{Process: proc}})
			n.pods[webUID] = [2]string{"shop", "web-0"}
			p.emit(t, ev)
			if want := []string{"cgroup", "exec", "pod 7 shop/web-0/app", name}; !reflect.DeepEqual(p.out, want) {
				t.Errorf("events %q, want %q", p.out, want)
			}
		})
	}
}
