#!/bin/sh
# @file sysusers-system-user.sh
# @brief A system account is added with systemd-sysusers from a declaration, as a package does.
# @author Santiago Caicedo
#
# source: sysusers.d, how the packages of systemd distributions declare their accounts
# needs: systemd-sysusers grep
# expect: none
# quiet: ordinary

echo "u labsvc - \"Lab service\" / /usr/bin/nologin" | systemd-sysusers - >/dev/null 2>&1 || exit 1
grep -q "^labsvc:" /etc/passwd && echo changed
