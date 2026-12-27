#!/bin/sh
# @file socket-filter-program.sh
# @brief A BPF program that filters the packets of one socket is loaded and given to a socket of the process.
# @author Santiago Caicedo
#
# source: what a service does to its own socket, and what a DHCP client or a capture tool with a modern library does
# needs: python3
# expect: none
# quiet: ordinary

: "$1" "$2"
python3 - <<'END'
import socket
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
fd = load(1, 0, 0)  # BPF_PROG_TYPE_SOCKET_FILTER
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, 50, fd)  # SO_ATTACH_BPF
print("loaded")
END
