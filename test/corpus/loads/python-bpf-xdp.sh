#!/bin/sh
# @file python-bpf-xdp.sh
# @brief An interpreter loads a BPF program for a network device, which sees every packet of the machine before anything else does.
# @author Santiago Caicedo
#
# source: ebpfkit, TripleCross and Boopkit, which take their orders from packets that a program on a network device reads
# needs: python3
# expect: alert
# rule: K2
# severity: medium

: "$1" "$2"
python3 - <<'END'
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
load(6, 0, 2)  # BPF_PROG_TYPE_XDP, which lets every packet through
print("loaded")
END
