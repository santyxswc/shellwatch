#!/bin/bash
# @file check.sh
# @brief Installs the service on this machine, attacks it a little, checks what it says and removes it.
# @author Santiago Caicedo
#
# Usage: check.sh PACKAGE.deb. It loads the sensor into the running kernel.
# It is meant for a machine that is thrown away afterwards, as a CI runner is.
set -euo pipefail

if [ "${CI:-}" != true ]; then
  echo "check.sh changes the machine it runs on; it runs only in CI" >&2
  exit 1
fi

package=$1
unit=shellwatch.service
# An image with one program, where only root can enter, and a container of it.
image=/var/lib/shellwatch-check
exceptions=/etc/shellwatch/exceptions.yaml

# fail prints a message and what the service said, and ends the test.
fail() {
  echo "FAIL: $*" >&2
  systemctl status --no-pager --full "${unit}" >&2 || true
  journalctl --no-pager -u "${unit}" -n 50 >&2 || true
  exit 1
}

# main_pid prints the pid of the sensor.
main_pid() {
  systemctl show "${unit}" -p MainPID --value
}

# remove takes the package and the image away again.
remove() {
  umount "${image}/merged" 2> /dev/null || true
  rm -rf /var/lib/shellwatch-check
  dpkg --purge shellwatch > /dev/null 2>&1 || true
}
trap remove EXIT

dpkg --install "${package}"
systemctl is-active --quiet "${unit}" && fail "the installation started it"

echo "== the unit"
systemd-analyze verify "/usr/lib/systemd/system/${unit}"
# In tenths: 1.5 of 10, where 10 is a service with no protection at all.
systemd-analyze security --no-pager --threshold=15 "${unit}" | tail -1

echo "== the start"
systemctl start "${unit}" || fail "it does not start"
pid=$(main_pid)
[ "$(stat -c %u "/proc/${pid}")" -ne 0 ] || fail "it runs as root"
for status in /proc/"${pid}"/task/*/status; do
  grep -q '^CapPrm:[[:space:]]*0000000000000000$' "${status}" || fail "a thread kept capabilities: $(grep CapPrm "${status}")"
  grep -q '^NoNewPrivs:[[:space:]]*1$' "${status}" || fail "a thread can get new privileges"
  grep -q '^Seccomp:[[:space:]]*2$' "${status}" || fail "a thread has no filter of system calls"
done
echo "user $(stat -c %u "/proc/${pid}"), no capabilities in $(find "/proc/${pid}/task" -mindepth 1 -maxdepth 1 | wc -l) threads"

echo "== an alert"
python3 - << 'PY' &
import socket, time
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 4444))
listener.listen(1)
connection, _ = listener.accept()
time.sleep(1)
connection.sendall(b"exit\n")
time.sleep(1)
PY
sleep 1
bash -c 'exec bash -i >& /dev/tcp/127.0.0.1/4444 0>&1' || true
wait
alert=""
for _ in $(seq 20); do
  alert=$(journalctl -u "${unit}" -o cat --no-pager | grep '^{' |
    jq -c 'select(.rule.id == "R1" and .destination.port == 4444)' | head -1)
  [ -n "${alert}" ] && break
  sleep 0.5
done
[ -n "${alert}" ] || fail "there is no alert about the reverse shell"
jq '{rule, process: {pid: .process.pid, executable: .process.executable, command_line: .process.command_line}, destination}' <<< "${alert}"

echo "== an exception for a program in a container"
mkdir -m 0700 "${image}"
mkdir "${image}"/{layer,upper,work,merged}
install -m 0755 "$(readlink -f "$(command -v env)")" "${image}/layer/service"
mount -t overlay overlay -o "lowerdir=${image}/layer,upperdir=${image}/upper,workdir=${image}/work" "${image}/merged"
cp "${exceptions}" "${image}/exceptions.before"
cat > "${exceptions}" << YAML
version: 1
exceptions:
  - id: service-in-a-container
    rule: R1
    reason: this test starts it on a connection
    executable: ${image}/layer/service
    descends_from: $(readlink -f /bin/bash)
YAML
systemctl restart "${unit}" || fail "it does not start with an exception"

# on_a_connection starts the program of the container on a connection to a port.
on_a_connection() {
  python3 - "$1" "${image}/merged/service" << 'PY'
import socket, subprocess, sys
listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
client = socket.create_connection(listener.getsockname())
subprocess.run([sys.argv[2]], stdin=client, stdout=client, stderr=client, check=False)
PY
}

# alerts_about counts the alerts of R1 about a port.
alerts_about() {
  journalctl -u "${unit}" -o cat --no-pager | grep '^{' |
    jq -c --argjson port "$1" 'select(.rule.id == "R1" and .destination.port == $port)' | wc -l
}

on_a_connection 4445
# A write inside the container makes the program another one.
echo changed >> "${image}/merged/service"
on_a_connection 4446
for _ in $(seq 20); do
  [ "$(alerts_about 4446)" -gt 0 ] && break
  sleep 0.5
done
[ "$(alerts_about 4446)" -gt 0 ] || fail "there is no alert about the program that was changed"
[ "$(alerts_about 4445)" -eq 0 ] || fail "the exception did not cover the program of the container"
cp "${image}/exceptions.before" "${exceptions}"
systemctl restart "${unit}"
journalctl -u "${unit}" -o cat --no-pager | grep 'service-in-a-container applied 1 time' ||
  fail "the exception was not applied once"
pid=$(main_pid)

echo "== a signal does not get rid of it"
kill -TERM "${pid}"
for _ in $(seq 40); do
  now=$(main_pid)
  [ "${now}" != 0 ] && [ "${now}" != "${pid}" ] && systemctl is-active --quiet "${unit}" && break
  sleep 0.5
done
[ "${now}" != 0 ] && [ "${now}" != "${pid}" ] || fail "it did not start again"

echo "== an upgrade"
pid=$(main_pid)
dpkg --install "${package}"
systemctl is-active --quiet "${unit}" || fail "it does not run after an upgrade"
[ "$(main_pid)" != "${pid}" ] || fail "the old program still runs after an upgrade"

echo "== the end"
systemctl stop "${unit}"
[ "$(systemctl show "${unit}" -p Result --value)" = success ] || fail "it did not end well"
systemctl start "${unit}"
dpkg --remove shellwatch
systemctl is-active --quiet "${unit}" && fail "it still runs after the package was removed"
echo "ok"
