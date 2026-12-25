#!/usr/bin/env bash
set -Eeuo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
w="$1"; cd "$w"
e="$w/evidence"; mkdir -p "$e"
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOCKER_CONFIG="$w/client-config" DOCKER_HOST="unix://$w/dockerd.sock" HOME="$w/home"
mkdir -p "$HOME" "$DOCKER_CONFIG"
exec > >(tee -a "$e/qualification.log") 2>&1
if [[ "$(id -u)" != 0 ]]; then exit 2; fi
# Network namespace only, do not alter connectivity of host runner agent.
ip link set lo up
ip -j link show > "$e/net-links.json"; ip -j route show > "$e/net-routes.json"
python3 - <<'PY'
import socket
try:
 socket.create_connection(('1.1.1.1',443),2)
except OSError as ex: print('NEGATIVE_NETWORK_CONTROL',type(ex).__name__)
else: raise SystemExit('unexpected external route')
PY
cat /etc/os-release; uname -m; dpkg-query -W init-system-helpers libc6 libsystemd0 libseccomp2 iptables nftables
# A native route, same corpus and test oracle.
python3 --version
cp -a context native-context
python3 native-context/workload.py > "$e/native.json"
rm -rf native-context
# Install already staged exact packages with no package-manager network use.
dpkg-query -W docker-ce docker-ce-cli docker-buildx-plugin containerd.io docker.io docker-cli containerd runc || true
for p in docker.io docker-cli containerd runc; do
 if dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null | grep -qx installed; then dpkg --remove "$p"; fi
done
dpkg -i ./*.deb
dpkg-query -W docker-ce docker-ce-cli docker-buildx-plugin containerd.io
python3 - "$here" <<'PY'
import json,pathlib,hashlib,sys
p=pathlib.Path(sys.argv[1])/'executable-pins.json'
for r in json.loads(p.read_text()):
 if not r['path'].startswith(('./usr/bin/','./usr/libexec/')):continue
 f=pathlib.Path('/'+r['path'].removeprefix('./'));h=hashlib.file_digest(f.open('rb'),'sha256').hexdigest();assert h==r['sha256'] and f.stat().st_size==r['bytes'],f
 print('EXECUTABLE_PIN_PASS',str(f),h)
PY
/usr/bin/docker --version; /usr/bin/dockerd --version; /usr/bin/containerd --version; /usr/bin/runc --version; /usr/bin/docker buildx version
dstate="$w/owned-daemon"; mkdir -p "$dstate"
ctpid=; dpid=
cleanup() {
 set +e
 if [[ -n "$dpid" ]]; then /usr/bin/docker rm -f $(/usr/bin/docker ps -aq) 2>/dev/null; /usr/bin/docker image rm -f factory-synthetic:local factory-python:local 2>/dev/null; /usr/bin/docker builder prune -af; /usr/bin/docker ps -aq; kill "$dpid"; wait "$dpid"; fi
 if [[ -n "$ctpid" ]]; then kill "$ctpid"; wait "$ctpid"; fi
}
trap cleanup EXIT
start() {
 mkdir -p "$dstate/containerd-root" "$dstate/containerd-state"
 /usr/bin/containerd --address "$w/containerd.sock" --root "$dstate/containerd-root" --state "$dstate/containerd-state" >"$e/containerd-${1}.log" 2>&1 & ctpid=$!
 for i in $(seq 1 30); do [[ -S "$w/containerd.sock" ]] && break; sleep 1; done
 /usr/bin/dockerd --host "$DOCKER_HOST" --containerd "$w/containerd.sock" --data-root "$dstate/docker" --exec-root "$dstate/exec" --pidfile "$dstate/dockerd.pid" --bridge=none --iptables=false --ip6tables=false --ip-forward=false --ip-masq=false --storage-driver=overlay2 >"$e/dockerd-${1}.log" 2>&1 & dpid=$!
 for i in $(seq 1 45); do /usr/bin/docker info >/dev/null 2>&1 && break; sleep 1; done
 /usr/bin/docker info; /usr/bin/docker version; /usr/bin/docker buildx inspect default
 readlink -f "/proc/$dpid/exe"; readlink -f "/proc/$ctpid/exe"
 test "$(readlink -f /proc/$dpid/exe)" = /usr/bin/dockerd
 test "$(readlink -f /proc/$ctpid/exe)" = /usr/bin/containerd
 /usr/bin/ctr --address "$w/containerd.sock" version
}
# B cold daemon, pinned local OCI, actual BuildKit, container execution.
start cold
/usr/bin/docker load -i "$w/base-docker.tar"
/usr/bin/docker image inspect factory-python:local > "$e/base-readback.json"
python3 - "$w/base-identity.json" "$e/base-readback.json" <<'PY'
import sys,json
x=json.load(open(sys.argv[1]));y=json.load(open(sys.argv[2]))[0];assert x['config']==y['Id'] and x['diff_ids']==y['RootFS']['Layers']
PY
/usr/bin/docker buildx build --builder default --pull=false --network=none --no-cache --load --tag factory-synthetic:local context
/usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local cat /build-result.json > "$e/cold-build.json"
/usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local > "$e/cold.json"
cid=$(/usr/bin/docker run -d --pull=never --network=none factory-synthetic:local python -c 'import time; time.sleep(30)')
/usr/bin/docker inspect --format '{{.HostConfig.Runtime}} {{.State.Running}}' "$cid" | tee "$e/active-runtime.txt"
grep -qx 'runc true' "$e/active-runtime.txt"
/usr/bin/ctr --address "$w/containerd.sock" --namespace moby tasks ls | tee "$e/active-containerd-tasks.txt"
grep -q "$cid" "$e/active-containerd-tasks.txt"
ps -eo pid,comm,args | grep '[c]ontainerd-shim-runc-v2' | head -10
/usr/bin/docker rm -f "$cid"
# C warm pinned reuse
/usr/bin/docker buildx build --builder default --pull=false --network=none --load --tag factory-synthetic:local context
/usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local > "$e/warm.json"
cmp "$e/native.json" "$e/cold-build.json"; cmp "$e/native.json" "$e/cold.json"; cmp "$e/native.json" "$e/warm.json"
# No usable external route or pull.
if /usr/bin/docker run --rm --pull=never --network=none example.invalid/absent:never true; then exit 20; else echo MISSING_BASE_REFUSED; fi
/usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local python -c 'import socket; s=socket.socket(); s.settimeout(2); assert s.connect_ex(("1.1.1.1",443))!=0; print("CHILD_EXTERNAL_ROUTE_REFUSED")'
cleanup; dpid=;ctpid=
rm -rf "$dstate"; rm -f "$w/containerd.sock" "$w/dockerd.sock"
# Fresh owned daemon state and repeat load/execute, no upstream dependency.
start repeat
/usr/bin/docker load -i "$w/base-docker.tar"
/usr/bin/docker buildx build --builder default --pull=false --network=none --load --tag factory-synthetic:local context
/usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local > "$e/repeat.json"
cmp "$e/native.json" "$e/repeat.json"
cleanup; dpid=;ctpid=;rm -rf "$dstate"
test ! -e "$dstate"
echo 'L03_NATIVE_COLD_WARM_REPEAT_PASS'
