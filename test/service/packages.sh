#!/bin/sh
# @file packages.sh
# @brief Installs, upgrades and removes a package inside a container, and checks what each step leaves behind.
# @author Santiago Caicedo
#
# Usage: packages.sh PACKAGE, with a .deb or an .rpm. The sensor is not run.
set -eu

package=$1

# fail prints a message and ends the test.
fail() {
  echo "FAIL (${package}): $*" >&2
  exit 1
}

[ -e /.dockerenv ] || fail "this runs only in a container"

# step installs the package, installs it again as an upgrade does, or removes it.
step() {
  case "${package}:$1" in
    *.deb:install) dpkg --install "${package}" ;;
    *.deb:upgrade) dpkg --force-confdef --install "${package}" ;;
    *.deb:remove) dpkg --remove shellwatch ;;
    *.rpm:install) rpm --install "${package}" ;;
    *.rpm:upgrade) rpm --upgrade --force "${package}" ;;
    *.rpm:remove) rpm --erase shellwatch ;;
    *) fail "it is not a package that is known" ;;
  esac
}

config=/etc/shellwatch/exceptions.yaml

step install
shellwatch version
[ "$(stat -c '%u %a' /usr/bin/shellwatch)" = "0 755" ] || fail "somebody else can change the program"
[ "$(stat -c '%u %a' "${config}")" = "0 644" ] || fail "somebody else can change the exceptions"
[ -f /usr/lib/systemd/system/shellwatch.service ] || fail "there is no unit"
[ ! -e /etc/systemd/system/multi-user.target.wants/shellwatch.service ] || fail "the installation enabled the service"

echo "# mine" >> "${config}"
step upgrade
grep -q "^# mine$" "${config}" || fail "an upgrade threw the exceptions away"

step remove
[ ! -e /usr/bin/shellwatch ] || fail "the program is still there"
[ -e "${config}" ] || [ -e "${config}.rpmsave" ] || fail "the exceptions of the operator are gone"
echo "ok ${package}"
