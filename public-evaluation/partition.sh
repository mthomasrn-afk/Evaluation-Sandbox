#!/bin/bash
# SPDX-License-Identifier: MIT
# Host-only setup in isolated namespaces. No evaluated code runs as root.
set -euo pipefail
work=$1
harness=$2
jail=$3
uid=$4
gid=$5
shift 5
[[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[0-9]+$ ]]
mount --make-rprivate /
mkdir -p "$jail"/{usr,etc,dev,proc,work,harness,run,tmp}
# FreeCAD expects a home lookup; create only synthetic identity records.
printf 'runner:x:%s:%s:isolated:/work/home:/bin/false\n' "$uid" "$gid" > "$jail/etc/passwd"
printf 'runner:x:%s:\n' "$gid" > "$jail/etc/group"
for pair in /usr:usr /etc/alternatives:etc/alternatives /etc/fonts:etc/fonts "$harness":harness; do
  origin=${pair%:*}; destination="$jail/${pair#*:}"
  [[ -d $origin ]] || continue
  mkdir -p "$destination"
  mount --bind "$origin" "$destination"
  mount -o remount,bind,ro,nosuid,nodev "$destination"
done
for rel in bin sbin lib lib64; do
  if [[ -d /usr/$rel ]]; then ln -s "usr/$rel" "$jail/$rel"; fi
done
for file in null zero random urandom; do
  touch "$jail/dev/$file"
  mount --bind "/dev/$file" "$jail/dev/$file"
done
mount -t proc -o nosuid,nodev,noexec proc "$jail/proc"
mount --bind "$work" "$jail/work"
mount -o remount,bind,nosuid,nodev "$jail/work"
chmod 1777 "$jail/tmp"
exec chroot --userspec="$uid:$gid" --groups="$gid" "$jail" /usr/bin/setpriv --no-new-privs -- \
  /usr/bin/env -i HOME=/work/home TMPDIR=/work/tmp PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
  "$@"
