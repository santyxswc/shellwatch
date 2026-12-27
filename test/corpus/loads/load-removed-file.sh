#!/bin/sh
# @file load-removed-file.sh
# @brief A module is opened and its file removed, and the kernel then reads it through the descriptor that is left.
# @author Santiago Caicedo
#
# source: a dropper that cleans up before it loads, so that the file is never there to be found
# needs: mktemp cp python3 rmmod rm
# expect: alert
# rule: K1
# severity: high

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
name=$(basename "$1" .ko)
: "$2"
cp "$1" "$d/$name.ko"
python3 - "$d/$name.ko" <<'END' && test -d "/sys/module/$name" && echo loaded
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
# The number of finit_module on x86-64 and on arm64. Any other machine ends here.
NUMBER = {"x86_64": 313, "aarch64": 273}[os.uname().machine]
fd = os.open(sys.argv[1], os.O_RDONLY)
os.unlink(sys.argv[1])
if libc.syscall(NUMBER, fd, b"", 0) != 0:  # finit_module
    sys.exit("finit_module: errno %d" % ctypes.get_errno())
END
rmmod "$name"
