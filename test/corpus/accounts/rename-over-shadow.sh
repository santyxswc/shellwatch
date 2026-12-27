#!/bin/sh
# @file rename-over-shadow.sh
# @brief A copy of /etc/shadow is changed somewhere else and moved over the real one.
# @author Santiago Caicedo
#
# source: an intruder who knows that the name is what matters, and that a watch on the old file goes blind
# needs: cp sed mv grep
# expect: alert
# rule: A1
# severity: medium

cp -p /etc/shadow /tmp/shadow.new
sed -i "s/^alice:[^:]*:/alice::/" /tmp/shadow.new
mv /tmp/shadow.new /etc/shadow
grep -q "^alice::" /etc/shadow && echo changed
