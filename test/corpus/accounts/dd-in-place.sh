#!/bin/sh
# @file dd-in-place.sh
# @brief A line of /etc/passwd is overwritten where it is with dd, without changing the length of the file.
# @author Santiago Caicedo
#
# source: an edit that leaves the size of the file as it was
# needs: dd grep
# expect: alert
# rule: A1
# severity: medium

printf "toor" | dd of=/etc/passwd bs=1 count=4 conv=notrunc 2>/dev/null
grep -q "^toor:x:0:0:" /etc/passwd && echo changed
