/*
 * @file identity_test.go
 * @brief Tests of reading the device of a mount from a list of mounts.
 * @author Santiago Caicedo
 */

package config

import (
	"bufio"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// mounts is a list of mounts as the kernel writes it.
const mounts = `22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sys rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
360 28 0:52 / /var/lib/docker/overlay2/x/merged rw,relatime - overlay overlay rw,lowerdir=/a:/b
401 28 4095:1048575 / /large rw - ext4 /dev/large rw
`

func TestMountDeviceFindsTheMountWithTheID(t *testing.T) {
	tests := []struct {
		name string
		id   uint64
		want uint32
	}{
		{name: "the first", id: 22, want: 21},
		{name: "a disk", id: 28, want: 259<<20 | 2},
		{name: "a bind mount", id: 36, want: 98 << 20},
		{name: "an id that starts like another", id: 360, want: 52},
		{name: "the largest numbers", id: 401, want: 4095<<20 | 1048575},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := mountDevice(strings.NewReader(mounts), tt.id)
			if err != nil || got != tt.want {
				t.Errorf("mountDevice(%d) = %d, %v, want %d", tt.id, got, err, tt.want)
			}
		})
	}
}

func TestMountDeviceRefuses(t *testing.T) {
	tests := []struct {
		name string
		list string
		is   error
		says string
	}{
		{name: "a mount that is not listed", list: mounts, is: errNoMount},
		{name: "an empty list", list: "", is: errNoMount},
		{name: "a line with too few fields", list: "7 1\n7\n\n", is: errNoMount},
		{name: "the id as a parent only", list: "8 7 0:1 / / rw\n", is: errNoMount},
		{name: "a device without a colon", list: "7 1 98 / / rw\n", says: "is not major:minor"},
		{name: "a major that is not a number", list: "7 1 x:0 / / rw\n", says: `device "x:0" of mount 7`},
		{name: "a minor that is not a number", list: "7 1 0:x / / rw\n", says: `device "0:x" of mount 7`},
		{name: "a major out of range", list: "7 1 4096:0 / / rw\n", is: strconv.ErrRange},
		{name: "a minor out of range", list: "7 1 0:1048576 / / rw\n", is: strconv.ErrRange},
		{name: "a negative number", list: "7 1 -1:0 / / rw\n", is: strconv.ErrSyntax},
		{name: "a line longer than the limit", list: "1 1 0:1 / /" + strings.Repeat("a", 1<<20) + "\n7 1 0:1 / / rw\n", is: bufio.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := mountDevice(strings.NewReader(tt.list), 7)
			if err == nil || got != 0 {
				t.Fatalf("mountDevice = %d, %v, want an error", got, err)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.is)
			}
			if !strings.Contains(err.Error(), tt.says) {
				t.Errorf("error = %v, want it to say %q", err, tt.says)
			}
		})
	}
}

func TestMountDeviceReadsLinesLongerThanItsFirstBuffer(t *testing.T) {
	list := "1 1 0:1 / / rw,lowerdir=" + strings.Repeat("a", 200<<10) + "\n7 1 0:9 / / rw\n"
	if got, err := mountDevice(strings.NewReader(list), 7); err != nil || got != 9 {
		t.Errorf("mountDevice = %d, %v, want 9", got, err)
	}
}

func TestMountDeviceReportsAReadThatFails(t *testing.T) {
	broken := errors.New("no list")
	if _, err := mountDevice(iotest.ErrReader(broken), 7); !errors.Is(err, broken) {
		t.Errorf("error = %v, want it to wrap %v", err, broken)
	}
}
