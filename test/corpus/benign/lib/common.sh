# @file common.sh
# @brief What the scenarios share: a free port, waiting for a listener, and an sshd of their own on the loopback.
# @author Santiago Caicedo

# free_port prints a TCP port of the loopback that nothing uses now.
free_port() {
	python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'
}

# wait_listening waits until something listens on the given TCP port, without connecting to it: a service
# that starts a program for each connection would start one for the question.
wait_listening() {
	python3 -c 'import sys,time
want=":%04X" % int(sys.argv[1])
end=time.time()+20
while time.time()<end:
    for line in open("/proc/net/tcp").read().splitlines()[1:]:
        f=line.split()
        if f[1].endswith(want) and f[3]=="0A": sys.exit(0)
    time.sleep(0.1)
sys.exit(1)' "$1"
}

# start_sshd starts an sshd of its own in the directory given, with keys made for it, and sets SSH_PORT and
# SSH_OPTS for the clients. It ends the scenario with status 77 where that cannot be done.
start_sshd() {
	sshd_dir=$1
	sshd_bin=$(command -v sshd) || exit 77
	ssh-keygen -q -t ed25519 -N '' -f "$sshd_dir/host_key" || exit 1
	ssh-keygen -q -t ed25519 -N '' -f "$sshd_dir/user_key" || exit 1
	cp "$sshd_dir/user_key.pub" "$sshd_dir/authorized_keys" || exit 1
	SSH_PORT=$(free_port)
	cat > "$sshd_dir/sshd_config" <<CONFIG
Port $SSH_PORT
ListenAddress 127.0.0.1
HostKey $sshd_dir/host_key
PidFile $sshd_dir/sshd.pid
AuthorizedKeysFile $sshd_dir/authorized_keys
PermitRootLogin yes
PasswordAuthentication no
UsePAM no
StrictModes no
Subsystem sftp internal-sftp
LogLevel ERROR
CONFIG
	# sshd refuses an account whose password is locked, which that of root often is, and this is not the
	# machine to change that on. So this sshd gets a view of its own, a mount namespace, in which root is
	# not locked and the directory sshd wants for its unprivileged half exists. Nothing outside it sees
	# either.
	printf 'root:*:19000:0:99999:7:::\n' > "$sshd_dir/shadow" && chmod 600 "$sshd_dir/shadow" || exit 1
	mkdir "$sshd_dir/run" || exit 1
	unshare --mount --propagation private /bin/sh -c '
		mount --bind "$1/shadow" /etc/shadow || exit 77
		if [ ! -d /run/sshd ]; then mount -t tmpfs tmpfs "$1/run" && mkdir "$1/run/sshd" && mount --bind "$1/run" /run || exit 77; fi
		exec "$2" -f "$1/sshd_config" -E "$1/sshd.log"' sh "$sshd_dir" "$sshd_bin"
	status=$?
	[ "$status" = 0 ] || { cat "$sshd_dir/sshd.log" 2>/dev/null; exit 77; }
	wait_listening "$SSH_PORT" || { cat "$sshd_dir/sshd.log"; exit 1; }
	SSH_OPTS="-i $sshd_dir/user_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
}

# stop_sshd ends the sshd that start_sshd started.
stop_sshd() {
	[ -f "$sshd_dir/sshd.pid" ] && kill "$(cat "$sshd_dir/sshd.pid")" 2>/dev/null
	return 0
}
