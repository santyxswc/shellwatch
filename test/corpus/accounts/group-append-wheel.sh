#!/bin/sh
# @file group-append-wheel.sh
# @brief An ordinary user is added to the group wheel by appending to its line of /etc/group with sed -i.
# @author Santiago Caicedo
#
# source: MITRE ATT&CK T1098.007, additional local groups
# needs: sed grep
# expect: alert
# rule: A1
# severity: medium

sed -i "s/^wheel:x:998:\$/wheel:x:998:alice/" /etc/group
grep -q "^wheel:x:998:alice" /etc/group && echo changed
