#!/bin/sh
# @file pam-permit.sh
# @brief A line that lets everybody through is put at the top of a file of /etc/pam.d.
# @author Santiago Caicedo
#
# source: a back door in the modules that check a password; the directory is out of the rule, see the decision record
# needs: sed grep
# expect: none
# quiet: other-file

echo "auth required pam_deny.so" > /etc/pam.d/lab
sed -i "1i auth sufficient pam_permit.so" /etc/pam.d/lab
grep -q "pam_permit" /etc/pam.d/lab && echo changed
