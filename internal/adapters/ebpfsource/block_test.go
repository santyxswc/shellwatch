//go:build linux && (amd64 || arm64)

/*
 * @file block_test.go
 * @brief Tests of what is decided before anything is loaded to refuse an execution: whether the kernel can, from
 *        a made-up /sys tree, and how the name of a shell is written for the kernel side.
 * @author Santiago Caicedo
 */

package ebpfsource

import (
	"errors"
	"strings"
	"testing"

	"github.com/santyxswc/shellwatch/internal/app/detect"
)

func TestTheListOfSecurityModulesDecides(t *testing.T) {
	tests := []struct {
		name string
		list *string
		want string
	}{
		{name: "bpf among others", list: new("capability,landlock,yama,bpf\n")},
		{name: "bpf alone and no end of line", list: new("bpf")},
		{name: "not there", list: new("capability,landlock,yama,apparmor\n"), want: "the BPF security module is not active on this kernel"},
		{name: "a name that only contains it", list: new("capability,ebpf,bpfilter\n"), want: "is not active"},
		{name: "empty", list: new(""), want: "cannot be read"},
		{name: "no file", want: "cannot be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{"sys/placeholder": ""}
			if tt.list != nil {
				files["sys/"+lsmList] = *tt.list
			}
			_, sys := tree(t, files)
			err := canBlock(sys)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("canBlock = %v, want nil", err)
			case tt.want != "" && (!errors.Is(err, ErrCannotBlock) || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("canBlock = %v, want ErrCannotBlock with %q", err, tt.want)
			}
		})
	}
}

func TestTheNameOfAShellMustFitInTheKey(t *testing.T) {
	for _, name := range detect.NamedShells() {
		key, err := shellName(name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		var got []byte
		for _, c := range key.Name {
			if c != 0 {
				got = append(got, byte(c))
			}
		}
		if string(got) != name {
			t.Errorf("the key of %q holds %q", name, got)
		}
	}
	for _, name := range []string{"", strings.Repeat("a", 17)} {
		if _, err := shellName(name); err == nil {
			t.Errorf("shellName(%q) = nil error, want one", name)
		}
	}
	if _, err := shellName(strings.Repeat("a", 16)); err != nil {
		t.Errorf("a name that fills the key: %v", err)
	}
}
