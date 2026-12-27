#!/bin/sh
# @file visudo-edit.sh
# @brief An administrator adds a rule to a file of /etc/sudoers.d with visudo, which checks it and puts it in place.
# @author Santiago Caicedo
#
# source: the way the manual says to edit the rules of sudo
# needs: visudo grep chmod cat
# expect: alert
# rule: A1
# severity: low

# visudo starts the editor with the file as its last argument.
cat > /tmp/editor <<"EOF"
#!/bin/sh
for file in "$@"; do :; done
echo "%wheel ALL=(ALL:ALL) ALL" >> "$file"
EOF
chmod 755 /tmp/editor
EDITOR=/tmp/editor VISUAL=/tmp/editor SUDO_EDITOR=/tmp/editor visudo -f /etc/sudoers.d/lab >/dev/null 2>&1
grep -q "^%wheel ALL" /etc/sudoers.d/lab && echo changed
