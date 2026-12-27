#!/bin/sh
# @file chage-expiry.sh
# @brief An administrator sets when a password expires with chage.
# @author Santiago Caicedo
#
# source: the policy of passwords of an organisation, applied by a script
# needs: chage grep
# expect: none
# quiet: ordinary

chage -M 90 alice
grep -q "^alice:[^:]*:[0-9]*:[0-9]*:90:" /etc/shadow && echo changed
