#!/bin/sh
# @file passwd-own-password.sh
# @brief A user changes their own password with passwd, which is set-user-ID to root.
# @author Santiago Caicedo
#
# source: what every user of a machine does
# needs: su passwd grep
# expect: none
# quiet: ordinary

echo "alice:first-password-of-the-lab" | chpasswd -c SHA512 || exit 1
before=$(grep "^alice:" /etc/shadow)
printf "first-password-of-the-lab\nsecond-password-0f-the-lab\nsecond-password-0f-the-lab\n" | su alice -s /bin/sh -c passwd >/dev/null 2>&1
test "$(grep "^alice:" /etc/shadow)" != "$before" && echo changed
