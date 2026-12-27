#!/bin/sh
# @file vipw-edit.sh
# @brief An administrator edits /etc/passwd with vipw, which locks the file and puts a new one in its place.
# @author Santiago Caicedo
#
# source: the way the manual says to edit the file by hand
# needs: vipw sleep grep chmod cat
# expect: none
# quiet: ordinary

# vipw starts the editor with the file as its last argument, and takes the
# file for unchanged when its time is the same to the second.
cat > /tmp/editor <<"EOF"
#!/bin/sh
for file in "$@"; do :; done
sleep 1
echo "bob:x:1001:1001::/home/bob:/usr/bin/nologin" >> "$file"
EOF
chmod 755 /tmp/editor
EDITOR=/tmp/editor VISUAL=/tmp/editor vipw >/dev/null 2>&1
grep -q "^bob:x:1001:1001:" /etc/passwd && echo changed
