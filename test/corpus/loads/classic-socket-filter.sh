#!/bin/sh
# @file classic-socket-filter.sh
# @brief A filter of the old kind is given with setsockopt to a socket that receives every packet of the machine.
# @author Santiago Caicedo
#
# source: BPFDoor, which waits behind such a filter for a packet with its password
# needs: python3
# expect: none
# quiet: classic

: "$1" "$2"
python3 - <<'END'
import ctypes, socket, struct
# One instruction: accept the packet whole.
code = ctypes.create_string_buffer(struct.pack("<HBBI", 0x06, 0, 0, 0xffff))
prog = struct.pack("HP", 1, ctypes.addressof(code))  # a length, padding, and a pointer
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))  # every protocol
s.setsockopt(socket.SOL_SOCKET, 26, prog)  # SO_ATTACH_FILTER
print("loaded")
END
