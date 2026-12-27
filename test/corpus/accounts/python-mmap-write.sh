#!/bin/sh
# @file python-mmap-write.sh
# @brief A Python program maps /etc/passwd and changes it through memory, with no write at all.
# @author Santiago Caicedo
#
# source: a write that a sensor that follows the write system calls does not see
# needs: python3 grep
# expect: alert
# rule: A1
# severity: medium

python3 -c "
import mmap
with open(\"/etc/passwd\", \"r+b\") as f:
    m = mmap.mmap(f.fileno(), 0)
    m[0:4] = b\"toor\"
    m.flush()
"
grep -q "^toor:x:0:0:" /etc/passwd && echo changed
