#!/bin/sh
# @file run-planted-program.sh
# @brief A copy of a program of the system with the set-user-ID bit, in a directory of its user, gives root to whoever runs it.
# @author Santiago Caicedo
#
# source: the copy of a shell that an intruder leaves to be root again, and CVE-2023-0386 (OverlayFS), which makes one out of nothing
# through: planted
# expect: alert
# rule: P4
# severity: high

"$1" "$2"
