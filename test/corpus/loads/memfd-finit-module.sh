#!/bin/sh
# @file memfd-finit-module.sh
# @brief A module is written to a file that exists only in memory, and the kernel reads it from there with finit_module.
# @author Santiago Caicedo
#
# source: a loader that keeps the module off the disk and still uses the call that every tool uses
# needs: python3 rmmod
# expect: alert
# rule: K1
# severity: high

name=$(basename "$1" .ko)
: "$2"
python3 - "$1" <<'END' && test -d "/sys/module/$name" && echo loaded
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = os.memfd_create("x")
os.write(fd, open(sys.argv[1], "rb").read())
if libc.syscall(313, fd, b"", 0) != 0:  # finit_module
    sys.exit("finit_module: errno %d" % ctypes.get_errno())
END
rmmod "$name"
