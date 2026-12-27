#!/bin/sh
# @file system-user-of-a-package.sh
# @brief A system account is added with useradd -r, as the script of a package does after it is installed.
# @author Santiago Caicedo
#
# source: the post-install script of a package that brings a service
# needs: useradd grep
# expect: none
# quiet: ordinary

useradd -r -M -d / -s /usr/bin/nologin labsvc 2>/dev/null
grep -q "^labsvc:" /etc/passwd && echo changed
