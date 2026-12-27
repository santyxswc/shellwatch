//go:build linux && (amd64 || arm64)

/*
 * @file hooks_test.go
 * @brief Tests of the order in which the programs are put on their hooks, and of which failure is told. None of
 *        them needs a kernel.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
)

// listed returns hooks with the given names, and the place in the list of the
// program of each.
func listed(names ...string) ([]hook, map[*ebpf.Program]int) {
	hooks := make([]hook, len(names))
	place := make(map[*ebpf.Program]int)
	for i, name := range names {
		hooks[i] = hook{name: name, prog: new(ebpf.Program)}
		place[hooks[i].prog] = i
	}
	return hooks, place
}

func TestTheProgramsOfOneHookArePutInTheOrderOfTheList(t *testing.T) {
	// As the sensor has them: the same hook more than once, and not in a row.
	hooks, place := listed("fork", "fork", "fork", "exec", "mmap", "mmap", "exec", "load", "mmap", "exec")
	for range 200 {
		var mu sync.Mutex
		order := make(map[string][]int)
		got, err := each(hooks, func(h hook) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			order[h.name] = append(order[h.name], place[h.prog])
			return place[h.prog], nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(got, want) {
			t.Fatalf("returned %v, want what each hook gave in the order of the list, %v", got, want)
		}
		for name, want := range map[string][]int{"fork": {0, 1, 2}, "exec": {3, 6, 9}, "mmap": {4, 5, 8}, "load": {7}} {
			if !slices.Equal(order[name], want) {
				t.Fatalf("the programs of %s were put in the order %v, want %v", name, order[name], want)
			}
		}
	}
}

func TestTheFailureThatIsToldIsTheFirstOfTheList(t *testing.T) {
	hooks, place := listed("fork", "exec", "fork", "mmap", "exec", "mmap", "fork")
	// Two hooks fail: the second program of exec, and the first one of mmap,
	// which comes before it in the list.
	fails := map[int]bool{4: true, 3: true}
	for range 200 {
		var mu sync.Mutex
		var put []int
		got, err := each(hooks, func(h hook) (int, error) {
			i := place[h.prog]
			if fails[i] {
				return 0, fmt.Errorf("hook %d", i)
			}
			mu.Lock()
			defer mu.Unlock()
			put = append(put, i)
			return i, nil
		})
		if err == nil || err.Error() != "hook 3" {
			t.Fatalf("err = %v, want the failure of the first hook of the list that failed, hook 3", err)
		}
		// What was made is returned, for the caller to undo: every program
		// of fork, the first of exec, and nothing of mmap after its failure.
		if want := []int{0, 1, 2, 6}; !slices.Equal(got, want) {
			t.Fatalf("returned %v, want %v", got, want)
		}
		slices.Sort(put)
		if !slices.Equal(put, got) {
			t.Fatalf("%v were put and %v returned", put, got)
		}
	}
}

func TestNoHooksAreNoFailure(t *testing.T) {
	got, err := each(nil, func(hook) (int, error) { return 0, errors.New("called") })
	if err != nil || len(got) != 0 {
		t.Fatalf("each = %v, %v; want nothing and no error", got, err)
	}
}
