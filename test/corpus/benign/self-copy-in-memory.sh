#!/bin/sh
# @file self-copy-in-memory.sh
# @brief A program copies its own file into an anonymous file in memory and runs the copy, the way runc and crun do before they go into a container so that nothing in the container can write to the program.
# @author Santiago Caicedo
#
# needs: python3
# copies: python3
# below: sh

. "$(dirname "$0")/lib/common.sh"
out=$(python3 -c 'import os
m=os.memfd_create("python_cloned:/proc/self/exe",os.MFD_CLOEXEC)
with open("/proc/self/exe","rb") as f:
    data=f.read()
while data:
    data=data[os.write(m,data):]
os.execv("/proc/self/fd/%d"%m,["python3","-c","print(\"copy\")"])')
[ "$out" = copy ]
