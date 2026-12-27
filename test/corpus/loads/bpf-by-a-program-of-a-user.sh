#!/bin/sh
# @file bpf-by-a-program-of-a-user.sh
# @brief Root runs a copy of an interpreter that belongs to an ordinary user, and it loads a BPF program for the functions of the kernel.
# @author Santiago Caicedo
#
# source: a loader that an intruder brought and left in a directory of its own, run with the privileges it took
# needs: mktemp cp chown chmod python3 rm
# expect: alert
# rule: K2
# severity: high

: "$1" "$2"
d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
chmod 755 "$d"
cp "$(command -v python3)" "$d/python3" && chown 12345 "$d/python3"
"$d/python3" - <<'END'
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
# The number of bpf on x86-64 and on arm64. Any other machine ends here.
NUMBER = {"x86_64": 321, "aarch64": 280}[os.uname().machine]
def load(kind, attach, result):
    # Two instructions: put a number in r0, and return.
    code = ctypes.create_string_buffer(struct.pack("<BBhiBBhi", 0xb7, 0, 0, result, 0x95, 0, 0, 0))
    gpl = ctypes.create_string_buffer(b"GPL")
    attr = struct.pack("<IIQQIIQII16sII", kind, 2, ctypes.addressof(code), ctypes.addressof(gpl), 0, 0, 0, 0, 0, b"lab", 0, attach)
    attr = ctypes.create_string_buffer(attr.ljust(128, b"\0"))
    fd = libc.syscall(NUMBER, 5, attr, 128)  # bpf(BPF_PROG_LOAD)
    if fd < 0:
        sys.exit("bpf: errno %d" % ctypes.get_errno())
    return fd
load(2, 0, 0)  # BPF_PROG_TYPE_KPROBE
print("loaded")
END
