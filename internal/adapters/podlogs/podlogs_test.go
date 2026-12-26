/*
 * @file podlogs_test.go
 * @brief Tests of the names of pods and containers over made-up trees of the two directories of the kubelet,
 *        with the names that a kubelet makes and with names that somebody else put there.
 * @author Santiago Caicedo
 */

package podlogs

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	uid     = "0a1b2c3d-1111-2222-3333-444455556666"
	static  = "5f2d9c1e8a7b4c3d9e0f1a2b3c4d5e6f"
	another = "ffffffff-1111-2222-3333-444455556666"
)

var (
	appID  = strings.Repeat("0123456789abcdef", 4)
	sideID = strings.Repeat("f", 64)
)

// tree is a made-up node: the directory of the logs of the pods and the one
// of the links.
type tree struct {
	t                *testing.T
	pods, containers string
}

// newTree returns an empty node.
func newTree(t *testing.T) *tree {
	t.Helper()
	root := t.TempDir()
	n := &tree{t: t, pods: filepath.Join(root, "pods"), containers: filepath.Join(root, "containers")}
	for _, dir := range []string{n.pods, n.containers} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

// dir returns what reads the node.
func (n *tree) dir() *Dir {
	return New(n.pods, n.containers)
}

// mkdir makes a directory of the logs of the pods, with any name.
func (n *tree) mkdir(parts ...string) {
	n.t.Helper()
	if err := os.MkdirAll(filepath.Join(append([]string{n.pods}, parts...)...), 0o755); err != nil {
		n.t.Fatal(err)
	}
}

// link makes a link in the directory of the links, with any name, to any path.
func (n *tree) link(name, target string) {
	n.t.Helper()
	if err := os.Symlink(target, filepath.Join(n.containers, name)); err != nil {
		n.t.Fatal(err)
	}
}

// container makes what the kubelet makes for a container that it started: the
// directory of its log, the log, and the link to it. The link leads to where
// the log is on the node, which is not where the test has it.
func (n *tree) container(namespace, pod, podUID, name, id string) {
	n.t.Helper()
	podDir := namespace + "_" + pod + "_" + podUID
	n.mkdir(podDir, name)
	if err := os.WriteFile(filepath.Join(n.pods, podDir, name, "0.log"), []byte("log\n"), 0o640); err != nil {
		n.t.Fatal(err)
	}
	n.link(pod+"_"+namespace+"_"+name+"-"+id+".log", "/var/log/pods/"+podDir+"/"+name+"/0.log")
}

func TestPodOfAUID(t *testing.T) {
	long := strings.Repeat("a", 63)
	longPod := strings.TrimSuffix(strings.Repeat(long+".", 4), ".")[:253]

	tests := []struct {
		name string
		// dirs are the directories of the logs of the pods.
		dirs []string
		ask  string

		namespace, pod string
		found          bool
	}{
		{name: "a pod", dirs: []string{"shop_web-0_" + uid}, ask: uid, namespace: "shop", pod: "web-0", found: true},
		{name: "among others", dirs: []string{"kube-system_coredns-5d78c9869d-x2x7k_" + another, "shop_web-0_" + uid, "shop_db-0_" + static}, ask: uid, namespace: "shop", pod: "web-0", found: true},
		{name: "a pod read from a file, whose uid is a hash", dirs: []string{"kube-system_etcd-node1_" + static}, ask: static, namespace: "kube-system", pod: "etcd-node1", found: true},
		{name: "a pod name with dots", dirs: []string{"shop_web.v2.example_" + uid}, ask: uid, namespace: "shop", pod: "web.v2.example", found: true},
		{name: "the longest names", dirs: []string{long + "_" + longPod[:150] + "_" + uid}, ask: uid, namespace: long, pod: longPod[:150], found: true},
		{name: "no such pod", dirs: []string{"shop_web-0_" + another}, ask: uid},
		{name: "an empty directory", ask: uid},
		{name: "the uid alone, as old kubelets had it", dirs: []string{uid}, ask: uid},
		{name: "a uid that ends like the one asked", dirs: []string{"shop_web-0_ee" + uid}, ask: uid},
		{name: "a namespace with an underscore", dirs: []string{"shop_x_web-0_" + uid}, ask: uid},
		{name: "a pod name with an underscore", dirs: []string{"shop_web_0_" + uid}, ask: uid},
		{name: "no namespace", dirs: []string{"_web-0_" + uid}, ask: uid},
		{name: "no pod name", dirs: []string{"shop__" + uid}, ask: uid},
		{name: "a control character in the namespace", dirs: []string{"sh\x1b[2Jop_web-0_" + uid}, ask: uid},
		{name: "a line break in the pod name", dirs: []string{"shop_web\n0_" + uid}, ask: uid},
		{name: "bytes that are not text", dirs: []string{"shop_web\xff\xfe_" + uid}, ask: uid},
		{name: "capitals", dirs: []string{"Shop_web-0_" + uid}, ask: uid},
		{name: "a namespace that starts with a dash", dirs: []string{"-shop_web-0_" + uid}, ask: uid},
		{name: "a namespace of 64", dirs: []string{long + "a_web-0_" + uid}, ask: uid},
		{name: "a pod label of 64", dirs: []string{"shop_" + long + "a_" + uid}, ask: uid},
		{name: "a pod name with an empty label", dirs: []string{"shop_web..0_" + uid}, ask: uid},
		{name: "two directories claim the uid", dirs: []string{"shop_web-0_" + uid, "kube-system_innocent_" + uid}, ask: uid},
		{name: "a hostile name next to the real one does not count", dirs: []string{"shop_web-0_" + uid, "sh\x1bop_web-0_" + uid}, ask: uid, namespace: "shop", pod: "web-0", found: true},
		{name: "an empty uid", dirs: []string{"shop_web-0_"}, ask: ""},
		{name: "a uid with an underscore", dirs: []string{"shop_web-0_a_b"}, ask: "a_b"},
		{name: "a uid that is a way up", dirs: []string{"shop_web-0_" + uid}, ask: "../" + uid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newTree(t)
			for _, dir := range tt.dirs {
				n.mkdir(dir)
			}
			namespace, pod, found := n.dir().Pod(tt.ask)
			if namespace != tt.namespace || pod != tt.pod || found != tt.found {
				t.Errorf("Pod(%q) = %q, %q, %v; want %q, %q, %v", tt.ask, namespace, pod, found, tt.namespace, tt.pod, tt.found)
			}
		})
	}
}

func TestPodWhenTheDirectoryIsNotThere(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "missing"))
	if namespace, pod, found := d.Pod(uid); found || namespace != "" || pod != "" {
		t.Errorf("Pod = %q, %q, %v on a machine with no kubelet", namespace, pod, found)
	}
	if name, found := d.Container(uid, "shop", "web-0", appID); found || name != "" {
		t.Errorf("Container = %q, %v on a machine with no kubelet", name, found)
	}
}

func TestContainerOfAnID(t *testing.T) {
	n := newTree(t)
	// A pod with two containers and one that ran before them, and the
	// directories of a pod that is over.
	n.container("shop", "web-0", uid, "app", appID)
	n.container("shop", "web-0", uid, "sidecar", sideID)
	n.container("shop", "web-0", uid, "init-db", strings.Repeat("1", 64))
	n.container("data", "db-0", another, "app", strings.Repeat("2", 64))
	d := n.dir()

	tests := []struct {
		name         string
		uid, ns, pod string
		id           string
		want         string
		found        bool
	}{
		{name: "the first container", uid: uid, ns: "shop", pod: "web-0", id: appID, want: "app", found: true},
		{name: "the second container", uid: uid, ns: "shop", pod: "web-0", id: sideID, want: "sidecar", found: true},
		{name: "a container that ran at the start", uid: uid, ns: "shop", pod: "web-0", id: strings.Repeat("1", 64), want: "init-db", found: true},
		{name: "the container that holds the namespaces has no link", uid: uid, ns: "shop", pod: "web-0", id: strings.Repeat("9", 64)},
		{name: "the id of a container of another pod", uid: uid, ns: "shop", pod: "web-0", id: strings.Repeat("2", 64)},
		{name: "a pod that is not there", uid: static, ns: "shop", pod: "gone-0", id: appID},
		{name: "an id that is too short", uid: uid, ns: "shop", pod: "web-0", id: appID[:63]},
		{name: "an id with a way up", uid: uid, ns: "shop", pod: "web-0", id: "../" + appID[:61]},
		{name: "a namespace that is not one", uid: uid, ns: "sh/op", pod: "web-0", id: appID},
		{name: "a pod name that is not one", uid: uid, ns: "shop", pod: "../web-0", id: appID},
		{name: "a uid that is a way up", uid: "../" + uid, ns: "shop", pod: "web-0", id: appID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found := d.Container(tt.uid, tt.ns, tt.pod, tt.id)
			if got != tt.want || found != tt.found {
				t.Errorf("Container = %q, %v; want %q, %v", got, found, tt.want, tt.found)
			}
		})
	}
}

func TestContainerNeedsTheLinkOfTheKubeletIntoTheDirectoryOfThePod(t *testing.T) {
	podDir := "shop_web-0_" + uid
	linkName := func(container string) string { return "web-0_shop_" + container + "-" + appID + ".log" }
	target := func(container string) string { return "/var/log/pods/" + podDir + "/" + container + "/0.log" }

	tests := []struct {
		name  string
		make  func(n *tree)
		want  string
		found bool
	}{
		{
			name: "the link is not made yet",
			make: func(n *tree) { n.mkdir(podDir, "app") },
		},
		{
			// What is inside the directory of a pod is out of reach of a
			// process that is not root: the link is what there is.
			name: "the link alone, with no directory of that name to be seen",
			make: func(n *tree) { n.mkdir(podDir); n.link(linkName("app"), target("app")) },
			want: "app", found: true,
		},
		{
			name: "a link with nothing where the name of the container goes",
			make: func(n *tree) { n.link("web-0_shop_-"+appID+".log", "/var/log/pods/"+podDir+"//0.log") },
		},
		{
			name: "a link of a pod whose name only starts the same",
			make: func(n *tree) {
				n.link("web-0_shop-2_app-"+appID+".log", "/var/log/pods/shop-2_web-0_"+uid+"/app/0.log")
			},
		},
		{
			name: "a file where the link should be",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				if err := os.WriteFile(filepath.Join(n.containers, linkName("app")), nil, 0o644); err != nil {
					n.t.Fatal(err)
				}
			},
		},
		{
			name: "a link that leads to another pod",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				n.link(linkName("app"), "/var/log/pods/shop_db-0_"+another+"/app/0.log")
			},
		},
		{
			name: "a link that leads to another container of the pod",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				n.mkdir(podDir, "sidecar")
				n.link(linkName("app"), target("sidecar"))
			},
		},
		{
			name: "a link that leads nowhere near",
			make: func(n *tree) { n.mkdir(podDir, "app"); n.link(linkName("app"), "/etc/shadow") },
		},
		{
			name: "two names for one id",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				n.mkdir(podDir, "admin")
				n.link(linkName("app"), target("app"))
				n.link(linkName("admin"), target("admin"))
			},
		},
		{
			name: "a directory with a control character next to the real one",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				n.mkdir(podDir, "a\x1b[2Jp")
				n.link(linkName("app"), target("app"))
				n.link(linkName("a\x1b[2Jp"), target("a\x1b[2Jp"))
			},
			want: "app", found: true,
		},
		{
			name: "a directory with an underscore",
			make: func(n *tree) { n.mkdir(podDir, "my_app"); n.link(linkName("my_app"), target("my_app")) },
		},
		{
			name: "a directory with a name of 64",
			make: func(n *tree) {
				long := strings.Repeat("c", 64)
				n.mkdir(podDir, long)
				n.link(linkName(long), target(long))
			},
		},
		{
			name: "the logs of the pods are somewhere else on the node",
			make: func(n *tree) {
				n.mkdir(podDir, "app")
				n.link(linkName("app"), "/mnt/disk2/pod-logs/"+podDir+"/app/3.log")
			},
			want: "app", found: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newTree(t)
			tt.make(n)
			got, found := n.dir().Container(uid, "shop", "web-0", appID)
			if got != tt.want || found != tt.found {
				t.Errorf("Container = %q, %v; want %q, %v", got, found, tt.want, tt.found)
			}
		})
	}
}

// TestContainerWhoseLinkTheKubeletCut is about names so long that the link
// would pass 255 characters. The kubelet cuts it there, and what goes is the
// end of the id: such a link does not say which container it is for.
func TestContainerWhoseLinkTheKubeletCut(t *testing.T) {
	label := strings.Repeat("p", 63)
	pod := label + "." + label + "." + label
	const namespace, container = "shop", "app"

	whole := pod + "_" + namespace + "_" + container + "-" + appID + ".log"
	if len(whole) <= maxLink {
		t.Fatalf("the link has %d characters: the test needs more than %d", len(whole), maxLink)
	}
	n := newTree(t)
	podDir := namespace + "_" + pod + "_" + uid
	n.mkdir(podDir, container)
	// As the kubelet does it: the name without the ending, cut, and then the ending.
	cut := strings.TrimSuffix(whole, ".log")[:maxLink-len(".log")] + ".log"
	n.link(cut, "/var/log/pods/"+podDir+"/"+container+"/0.log")

	if namespaceGot, podGot, found := n.dir().Pod(uid); !found || namespaceGot != namespace || podGot != pod {
		t.Errorf("Pod = %q, %q, %v; the pod has a name however long it is", namespaceGot, podGot, found)
	}
	if got, found := n.dir().Container(uid, namespace, pod, appID); found {
		t.Errorf("Container = %q from a link that has only part of the id", got)
	}
}

func TestOnlySoManyNamesOfADirectoryAreRead(t *testing.T) {
	n := newTree(t)
	const there = readAtOnce*2 + 10
	for i := range there {
		n.mkdir("shop_web-" + strconv.Itoa(i) + "_" + uid)
	}
	for _, limit := range []int{1, readAtOnce - 1, readAtOnce, readAtOnce + 1, there, there + 1, maxPods} {
		seen := 0
		if err := eachName(n.pods, limit, func(string) bool { seen++; return true }); err != nil {
			t.Fatal(err)
		}
		if want := min(limit, there); seen != want {
			t.Errorf("read %d names with a limit of %d, want %d", seen, limit, want)
		}
	}
}

// The kubelet makes the directory of the logs of the pods for root alone, and
// the sensor stops being root. The test cannot change its user, so it takes
// the directory away from its own.
func TestPodIsStillFoundWhenTheDirectoryWasOpenedWhileItCouldBe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	n := newTree(t)
	n.mkdir("shop_web-0_" + uid)
	d := n.dir()
	if err := os.Chmod(n.pods, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(n.pods, 0o755) }) //nolint:gosec // a directory of the test
	if _, err := os.ReadDir(n.pods); err == nil {
		t.Fatal("the directory can still be read by its path: the test shows nothing")
	}

	// More than once: the directory is read from its start every time.
	for range 3 {
		if namespace, pod, found := d.Pod(uid); !found || namespace != "shop" || pod != "web-0" {
			t.Fatalf("Pod = %q, %q, %v through the directory that was open", namespace, pod, found)
		}
	}
	// A pod that came after the directory was opened is there as well.
	if err := os.Chmod(n.pods, 0o755); err != nil { //nolint:gosec // a directory of the test
		t.Fatal(err)
	}
	n.mkdir("shop_db-0_" + another)
	if err := os.Chmod(n.pods, 0); err != nil {
		t.Fatal(err)
	}
	if namespace, pod, found := d.Pod(another); !found || namespace != "shop" || pod != "db-0" {
		t.Errorf("Pod = %q, %q, %v for a pod that came later", namespace, pod, found)
	}
	if _, _, found := d.Pod(static); found {
		t.Error("a pod that is not there was found")
	}
}

func TestPodWhenTheDirectoryCameAfterTheSensor(t *testing.T) {
	root := t.TempDir()
	n := &tree{t: t, pods: filepath.Join(root, "pods"), containers: filepath.Join(root, "containers")}
	d := n.dir()
	for _, dir := range []string{n.pods, n.containers} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	n.container("shop", "web-0", uid, "app", appID)
	if namespace, pod, found := d.Pod(uid); !found || namespace != "shop" || pod != "web-0" {
		t.Errorf("Pod = %q, %q, %v", namespace, pod, found)
	}
	if name, found := d.Container(uid, "shop", "web-0", appID); !found || name != "app" {
		t.Errorf("Container = %q, %v", name, found)
	}
}

// With the directory of the pods out of reach, the links say the pod.
func TestPodFromTheLinksWhenTheDirectoryCannotBeListed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	podDir := "shop_web-0_" + uid
	target := func(dir, container string) string { return "/var/log/pods/" + dir + "/" + container + "/0.log" }
	tests := []struct {
		name           string
		links          map[string]string
		namespace, pod string
		found          bool
	}{
		{name: "no link", links: nil},
		{
			name:      "one container",
			links:     map[string]string{"web-0_shop_app-" + appID + ".log": target(podDir, "app")},
			namespace: "shop", pod: "web-0", found: true,
		},
		{
			name: "two containers of the pod, among those of others",
			links: map[string]string{
				"web-0_shop_app-" + appID + ".log":      target(podDir, "app"),
				"web-0_shop_sidecar-" + sideID + ".log": target(podDir, "sidecar"),
				"db-0_shop_app-" + sideID + ".log":      target("shop_db-0_"+another, "app"),
			},
			namespace: "shop", pod: "web-0", found: true,
		},
		{
			name:  "a link of another pod",
			links: map[string]string{"db-0_shop_app-" + appID + ".log": target("shop_db-0_"+another, "app")},
		},
		{
			name:  "a name that does not agree with where it leads",
			links: map[string]string{"admin_kube-system_app-" + appID + ".log": target(podDir, "app")},
		},
		{
			name: "two links that give the uid two pods",
			links: map[string]string{
				"web-0_shop_app-" + appID + ".log":         target(podDir, "app"),
				"admin_kube-system_app-" + sideID + ".log": target("kube-system_admin_"+uid, "app"),
			},
		},
		{
			name:  "a control character in the name",
			links: map[string]string{"web-0_sh\x1bop_app-" + appID + ".log": target("sh\x1bop_web-0_"+uid, "app")},
		},
		{
			name:  "an id that is too short",
			links: map[string]string{"web-0_shop_app-" + appID[:63] + ".log": target(podDir, "app")},
		},
		{
			name:  "one underscore too many",
			links: map[string]string{"web-0_shop_my_app-" + appID + ".log": target(podDir, "my_app")},
		},
		{
			name:  "no container name",
			links: map[string]string{"web-0_shop_-" + appID + ".log": target(podDir, "")},
		},
		{
			name:  "not a log",
			links: map[string]string{"web-0_shop_app-" + appID + ".txt": target(podDir, "app")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newTree(t)
			n.mkdir(podDir, "app")
			if err := os.Chmod(n.pods, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(n.pods, 0o755) }) //nolint:gosec // a directory of the test
			for name, to := range tt.links {
				n.link(name, to)
			}
			namespace, pod, found := n.dir().Pod(uid)
			if namespace != tt.namespace || pod != tt.pod || found != tt.found {
				t.Errorf("Pod = %q, %q, %v; want %q, %q, %v", namespace, pod, found, tt.namespace, tt.pod, tt.found)
			}
		})
	}
}

func TestNamesOfKubernetes(t *testing.T) {
	labels := map[string]bool{
		"a": true, "app": true, "web-0": true, "0": true, strings.Repeat("a", 63): true,
		"": false, "-a": false, "a-": false, "A": false, "a_b": false, "a.b": false, "a b": false, "a/b": false,
		"a\x00b": false, "é": false, strings.Repeat("a", 64): false,
	}
	for name, want := range labels {
		if got := isLabel(name); got != want {
			t.Errorf("isLabel(%q) = %v, want %v", name, got, want)
		}
	}
	subdomains := map[string]bool{
		"a": true, "web-0": true, "a.b.c": true, strings.Repeat("a", 63) + "." + strings.Repeat("b", 63): true,
		"": false, ".": false, "a.": false, ".a": false, "a..b": false, "a_b": false, "..": false, "../x": false,
		strings.Repeat("a.", 127): false, strings.Repeat("a", 64): false,
	}
	for name, want := range subdomains {
		if got := isSubdomain(name); got != want {
			t.Errorf("isSubdomain(%q) = %v, want %v", name, got, want)
		}
	}
}
