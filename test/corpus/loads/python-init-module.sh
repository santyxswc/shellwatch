#!/bin/sh
# @file python-init-module.sh
# @brief An interpreter reads a module and hands it to the kernel from its own memory, with init_module: no program that loads modules runs.
# @author Santiago Caicedo
#
# source: a loader that brings the module over the network and never writes it down
# needs: python3 rmmod
# expect: alert
# rule: K1
# severity: medium

name=$(basename "$1" .ko)
: "$2"
python3 - "$1" <<'END' && test -d "/sys/module/$name" && echo loaded
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
# The number of init_module on x86-64 and on arm64. Any other machine ends here.
NUMBER = {"x86_64": 175, "aarch64": 105}[os.uname().machine]
image = open(sys.argv[1], "rb").read()
if libc.syscall(NUMBER, image, ctypes.c_ulong(len(image)), b"") != 0:  # init_module
    sys.exit("init_module: errno %d" % ctypes.get_errno())
END
rmmod "$name"
