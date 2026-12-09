#!/bin/bash
# SPDX-License-Identifier: MIT
set -Eeuo pipefail
selector=${1:-all}
[[ "$selector" == all || "$selector" == freecad ]]
[[ ${RUNNER_OS:-} == Linux && ${RUNNER_ARCH:-} == X64 ]]
grep -qx 'VERSION_ID="24.04"' /etc/os-release
p="$(cd "$(dirname "$0")" && pwd)"
d=$(mktemp -d "$RUNNER_TEMP/sculta-eval.XXXXXXXX")
chmod 700 "$d"
trap 'sudo -n rm -rf -- "$d"' EXIT
w="$d/work"
mkdir "$w"
printf 'SANDBOX_RUNTIME image=%s version=%s kernel=%s\n' "${ImageOS:-unknown}" "${ImageVersion:-unknown}" "$(uname -r)"
# One architecture, one job. Downloads are public pinned inputs only.
start=$(date +%s)
python3 -B "$p/prepare.py" "$w" "$d/downloads"
printf 'PUBLIC_INTAKE_SECONDS %s\n' "$(($(date +%s)-start))"
inside() {
  jail=$1
  shift
  sudo -n /usr/bin/unshare --mount --net --pid --fork --kill-child /bin/bash "$p/partition.sh" \
    "$w" "$p" "$d/$jail" "$(id -u)" "$(id -g)" "$@"
}
# Acquire outside the jail before any evaluated child can alter the work tree.
provision_rc=0
bash "$p/native_provision.sh" acquire "$w" "$selector" || provision_rc=$?
printf 'NATIVE_ACQUIRE_RC %s\n' "$provision_rc"
inside build-root /usr/bin/python3 -B /harness/deny_sockets.py /bin/bash /harness/build_cli.sh
# Only export the fixtures the native receivers actually use.
export_rc=0
inside export-root /usr/bin/python3 -B /harness/deny_sockets.py \
  /usr/bin/python3 -B /harness/geometry.py /work/target/release/sculta /work/fixtures --fixtures-only || export_rc=$?
printf 'NATIVE_FIXTURE_EXPORT_RC %s\n' "$export_rc"
inside native-root /bin/bash /harness/native_provision.sh run /work /harness "$selector"
