#!/usr/bin/env bash
# Synthetic L04 only. Called inside isolated network namespace on owned disposable hosts.
set -Eeuo pipefail
mode="$1"; w="$2"; method="$3"; cd "$w"
e="$w/evidence"; mkdir -p "$e"
exec > >(tee -a "$e/qualification.log") 2>&1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOCKER_CONFIG="$w/client-config" DOCKER_HOST="unix://$w/dockerd.sock" HOME="$w/home"
mkdir -p "$HOME" "$DOCKER_CONFIG"
test "$(id -u)" = 0
ip link set lo up
ip -j link show > "$e/net-links.json"; ip -j route show > "$e/net-routes.json"
python3 - "$e" <<'PY'
import json,pathlib,socket,sys
e=pathlib.Path(sys.argv[1]); links=json.loads((e/'net-links.json').read_text()); routes=json.loads((e/'net-routes.json').read_text())
assert [x['ifname'] for x in links]==['lo'] and not routes
try:socket.create_connection(('1.1.1.1',443),2)
except OSError as ex:print('NEGATIVE_EXTERNAL_HOST_CONNECTION',type(ex).__name__)
else:raise SystemExit('unexpected external route')
PY
cat /etc/os-release; uname -srm; dpkg-query -W init-system-helpers libc6 libsystemd0 libseccomp2 iptables nftables
for p in docker.io docker-cli containerd runc; do
 if dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null | grep -qx installed; then dpkg --remove "$p"; fi
done
dpkg -i ./*.deb
dpkg-query -W docker-ce docker-ce-cli docker-buildx-plugin containerd.io
python3 - "$method" <<'PY'
import json,pathlib,hashlib,sys
count=0
for r in json.loads((pathlib.Path(sys.argv[1])/'executable-pins.json').read_text()):
 if not r['path'].startswith(('./usr/bin/','./usr/libexec/')):continue
 p=pathlib.Path('/'+r['path'].removeprefix('./'))
 h=hashlib.file_digest(p.open('rb'),'sha256').hexdigest();assert p.stat().st_size==r['bytes'] and h==r['sha256']
 print('EXECUTABLE_PIN_PASS',p,h);count+=1
assert count==9
PY
/usr/bin/docker --version; /usr/bin/dockerd --version; /usr/bin/containerd --version; /usr/bin/runc --version; /usr/bin/docker buildx version
dstate="$w/owned-daemon"; dpid=; cpid=
cleanup() {
 set +e
 if [[ -n "$dpid" ]]; then
  /usr/bin/docker ps -aq | xargs -r /usr/bin/docker rm -f
  /usr/bin/docker image ls -q | sort -u | xargs -r /usr/bin/docker image rm -f
  /usr/bin/docker builder prune -af
  kill "$dpid"; wait "$dpid"
 fi
 if [[ -n "$cpid" ]]; then kill "$cpid"; wait "$cpid"; fi
 dpid=;cpid=
 rm -rf "$dstate"; rm -f "$w/containerd.sock" "$w/dockerd.sock"
 set -e
 return 0
}
trap cleanup EXIT
start() {
 local poll
 test ! -e "$dstate"
 echo "CLEAN_DAEMON_STATE $1"
 mkdir -p "$dstate/containerd-root" "$dstate/containerd-state"
 /usr/bin/containerd --address "$w/containerd.sock" --root "$dstate/containerd-root" --state "$dstate/containerd-state" >"$e/containerd-$1.log" 2>&1 & cpid=$!
 for poll in $(seq 1 30); do [[ -S "$w/containerd.sock" ]] && break; sleep 1; done
 test -S "$w/containerd.sock"
 /usr/bin/dockerd --host "$DOCKER_HOST" --containerd "$w/containerd.sock" --data-root "$dstate/docker" --exec-root "$dstate/exec" --pidfile "$dstate/dockerd.pid" --bridge=none --iptables=false --ip6tables=false --ip-forward=false --ip-masq=false --storage-driver=overlay2 >"$e/dockerd-$1.log" 2>&1 & dpid=$!
 for poll in $(seq 1 45); do /usr/bin/docker info >/dev/null 2>&1 && break; sleep 1; done
 /usr/bin/docker info; /usr/bin/docker version
 test "$(readlink -f /proc/$dpid/exe)" = /usr/bin/dockerd
 test "$(readlink -f /proc/$cpid/exe)" = /usr/bin/containerd
 /usr/bin/ctr --address "$w/containerd.sock" version
 test -z "$(/usr/bin/docker image ls -q)"
 test -z "$(/usr/bin/docker ps -aq)"
}
oracle=8de83f3ce6943cb3c7081aacbb99d95caa8e88f8a549ca586fecf246fb9f4a5e
assert_output() {
 local f="$1"
 test "$(sha256sum "$f" | awk '{print $1}')" = "$oracle"
 echo "NORMALIZED_ORACLE_PASS $(basename "$f") $oracle"
}
run_test() {
 local tag="$1"
 /usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local cat /build-result.json > "$e/$tag-build.json"
 /usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local > "$e/$tag-run.json"
 assert_output "$e/$tag-build.json"; assert_output "$e/$tag-run.json"
 cmp "$e/$tag-build.json" "$e/$tag-run.json"
 if /usr/bin/docker run --rm --pull=never --network=none example.invalid/absent:never true; then exit 20; else echo MISSING_BASE_REFUSED; fi
 /usr/bin/docker run --rm --pull=never --network=none factory-synthetic:local python -c 'import socket; s=socket.socket(); s.settimeout(2); assert s.connect_ex(("1.1.1.1",443))!=0; print("CHILD_EXTERNAL_ROUTE_REFUSED")'
 cid=$(/usr/bin/docker run -d --pull=never --network=none factory-synthetic:local python -c 'import time; time.sleep(30)')
 /usr/bin/docker inspect --format '{{.HostConfig.Runtime}} {{.State.Running}}' "$cid" | tee "$e/$tag-runtime.txt"
 grep -qx 'runc true' "$e/$tag-runtime.txt"
 /usr/bin/ctr --address "$w/containerd.sock" --namespace moby tasks ls | tee "$e/$tag-containerd-tasks.txt"
 grep -q "$cid" "$e/$tag-containerd-tasks.txt"
 /usr/bin/docker rm -f "$cid"
}
if [[ "$mode" == linux ]]; then
 start linux
 /usr/bin/docker load -i base-docker.tar
 /usr/bin/docker image inspect factory-python:local > "$e/base-readback.json"
 python3 - "$w" <<'PY'
import pathlib,json,sys
p=pathlib.Path(sys.argv[1]); a=json.loads((p/'base-identity.json').read_text());b=json.loads((p/'evidence/base-readback.json').read_text())[0];assert a['config']==b['Id'] and a['diff_ids']==b['RootFS']['Layers']
PY
 /usr/bin/docker buildx build --builder default --pull=false --network=none --no-cache --load --tag factory-synthetic:local context
 run_test linux
 mkdir -p "$w/transfer"
 /usr/bin/docker image inspect factory-synthetic:local > "$e/image-inspect-linux.json"
 /usr/bin/docker save -o "$w/transfer/image.tar" factory-synthetic:local
 python3 - "$w" <<'PY'
import pathlib,json,hashlib,sys
w=pathlib.Path(sys.argv[1]);p=w/'transfer/image.tar';i=json.loads((w/'evidence/image-inspect-linux.json').read_text())[0]
identity={'bytes':p.stat().st_size,'sha256':hashlib.file_digest(p.open('rb'),'sha256').hexdigest(),'image_id':i['Id'],'diff_ids':i['RootFS']['Layers'],'os':i['Os'],'architecture':i['Architecture'],'normalized_sha256':'8de83f3ce6943cb3c7081aacbb99d95caa8e88f8a549ca586fecf246fb9f4a5e'}
assert identity['os']=='linux' and identity['architecture']=='amd64'
(w/'transfer/image-identity.json').write_text(json.dumps(identity,indent=2));print('EXPORTED_IMAGE',json.dumps(identity,sort_keys=True))
PY
 cp "$e/linux-run.json" "$w/transfer/linux.json"
 cp "$method/release-assets.json" "$w/transfer/public-source-associations.json"
 cleanup; trap - EXIT
 test ! -e "$dstate"; echo 'L04_LINUX_EXPORT_PASS'
elif [[ "$mode" == guest ]]; then
 python3 - "$w" <<'PY'
import pathlib,json,hashlib,sys
w=pathlib.Path(sys.argv[1]);q=json.loads((w/'image-identity.json').read_text());p=w/'image.tar'
assert p.stat().st_size==q['bytes'] and hashlib.file_digest(p.open('rb'),'sha256').hexdigest()==q['sha256']
assert hashlib.file_digest((w/'linux.json').open('rb'),'sha256').hexdigest()==q['normalized_sha256']
print('TRANSFER_VERIFIED',json.dumps(q,sort_keys=True))
PY
 for i in 1 2; do
  start "wsl-$i"
  /usr/bin/docker load -i image.tar
  /usr/bin/docker image inspect factory-synthetic:local > "$e/import-$i.json"
  python3 - "$w" "$i" <<'PY'
import pathlib,json,sys
w=pathlib.Path(sys.argv[1]);a=json.loads((w/'image-identity.json').read_text());b=json.loads((w/f'evidence/import-{sys.argv[2]}.json').read_text())[0]
assert a['image_id']==b['Id'] and a['diff_ids']==b['RootFS']['Layers'] and a['os']==b['Os'] and a['architecture']==b['Architecture']
print('EXACT_IMAGE_ID_LAYERS_PASS',b['Id'])
PY
  run_test "wsl-$i"
  cmp "$w/linux.json" "$e/wsl-$i-run.json"
  cleanup
  test ! -e "$dstate"
 done
 cmp "$e/wsl-1-run.json" "$e/wsl-2-run.json"
 trap - EXIT
 echo 'L04_WSL2_IMPORT_REPEAT_PASS'
else exit 3
fi
