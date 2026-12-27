//go:build linux && (amd64 || arm64)

/*
 * @file overlay_kernel_test.go
 * @brief Checks on a real kernel that a program on an overlay is known by the file of its layer, and that an exception can name it.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/santyxswc/shellwatch/internal/adapters/config"
	"github.com/santyxswc/shellwatch/internal/app/detect"
	"github.com/santyxswc/shellwatch/internal/domain"
)

// image is a layer with one program, and the containers that were made of it:
// overlays that share the layer and have each a place of its own for changes.
type image struct {
	dir string
	// program is the program in the layer.
	program string
}

// newImage makes a layer with a copy of true in it, on a file system in
// memory: what the tests run on may be an overlay itself.
func newImage(t *testing.T) *image {
	t.Helper()
	dir, err := os.MkdirTemp("", "shellwatch-image-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	if err := unix.Mount("shellwatch-test", dir, "tmpfs", unix.MS_NODEV, "mode=0755,size=64m"); err != nil {
		t.Fatalf("mount a tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	data, err := os.ReadFile(program(t, "true"))
	if err != nil {
		t.Fatal(err)
	}
	// Two layers: the program is in the lower one, as most of an image is.
	for _, layer := range []string{"base", "top"} {
		if err := os.Mkdir(filepath.Join(dir, layer), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	img := &image{dir: dir, program: filepath.Join(dir, "base", "service")}
	if err := os.WriteFile(img.program, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return img
}

// container mounts an overlay on the image and returns the path of the program
// in it.
func (img *image) container(t *testing.T, name string) string {
	t.Helper()
	at := map[string]string{}
	for _, part := range []string{"upper", "work", "merged"} {
		at[part] = filepath.Join(img.dir, name+"-"+part)
		if err := os.Mkdir(at[part], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	options := "lowerdir=" + filepath.Join(img.dir, "top") + ":" + filepath.Join(img.dir, "base") +
		",upperdir=" + at["upper"] + ",workdir=" + at["work"]
	if err := unix.Mount("overlay", at["merged"], "overlay", 0, options); err != nil {
		t.Fatalf("mount an overlay: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(at["merged"], unix.MNT_DETACH) })
	return filepath.Join(at["merged"], "service")
}

// change writes to a program the way an intruder in the container would, so
// that the overlay makes a copy of it for that container alone.
func change(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("changed"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAProgramOnAnOverlayIsKnownByTheFileOfItsLayer(t *testing.T) {
	requireKernel(t)
	img := newImage(t)
	one, two := img.container(t, "one"), img.container(t, "two")
	layer, err := config.Resolve(img.program)
	if err != nil {
		t.Fatal(err)
	}
	r := record(t, Options{})

	first, second := r.exec(run(t, exec.Command(one))), r.exec(run(t, exec.Command(two)))
	if first.Exe == second.Exe {
		t.Errorf("both containers report the file %+v; each has an overlay of its own", first.Exe)
	}
	for _, got := range []*domain.Exec{first, second} {
		if got.ExeLayer != layer.File {
			t.Errorf("layer = %+v, want %+v", got.ExeLayer, layer.File)
		}
	}

	change(t, one)
	if got := r.exec(run(t, exec.Command(one))); got.ExeLayer == layer.File || got.ExeLayer.IsZero() {
		t.Errorf("layer of the program that was changed = %+v, want the copy and not %+v", got.ExeLayer, layer.File)
	}
	if got := r.exec(run(t, exec.Command(two))); got.ExeLayer != layer.File {
		t.Errorf("layer in the other container = %+v, want still %+v", got.ExeLayer, layer.File)
	}
	if got := r.exec(run(t, exec.Command(img.program))); !got.ExeLayer.IsZero() {
		t.Errorf("layer of a program that is not on an overlay = %+v, want none", got.ExeLayer)
	}
}

func TestAnExceptionForAFileOfAnImageCoversEveryContainerUntilItIsChanged(t *testing.T) {
	requireKernel(t)
	client, _, _, _ := connected(t, "tcp4", "127.0.0.1:0")
	img := newImage(t)
	one, two := img.container(t, "one"), img.container(t, "two")
	from := launcher(t)
	except := exceptions(t, expected("service-of-the-image", img.program, from))
	w := watchWith(t, Options{}, except)

	for i, path := range []string{one, two} {
		if got := below(w, launch(t, w, from, client, path)); len(got) != 0 {
			t.Errorf("%d alert(s) about the program in a container, want none: %+v", len(got), got)
		}
		if hits := except.Hits(); hits[0].Count != uint64(i)+1 {
			t.Errorf("the exception applied %d time(s), want %d", hits[0].Count, i+1)
		}
	}

	change(t, one)
	got := below(w, launch(t, w, from, client, one))
	if len(got) != 1 || got[0].Rule != detect.DirectShell {
		t.Errorf("alerts about the program that was changed = %+v, want one of R1", got)
	}
	if got := below(w, launch(t, w, from, client, two)); len(got) != 0 {
		t.Errorf("%d alert(s) about the other container, want none: %+v", len(got), got)
	}
}
