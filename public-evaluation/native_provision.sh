#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Usage: bash native_provision.sh acquire WORK [all|freecad]
#        bash native_provision.sh run WORK HARNESS [all|freecad]
# Run mode is network-free; invoke it inside an independent isolated runtime.
set -euo pipefail
self="$(readlink -f -- "$0")"
here="$(dirname -- "$self")"
freecad_digest='e2028091b1e4168ce75f62f49e9a6694932f7865911a712efed1368ee96c39b2'
blender_digest='b7d09d1aa7c346fed1e56390e815dbf1589d47324734fbad9e2007fe75ca0b8d'
freecad_url='https://github.com/FreeCAD/FreeCAD/releases/download/26.3/FreeCAD_26.3-Linux-x86_64.AppImage'
blender_url='https://download.blender.org/release/Blender4.5/blender-4.5.17-linux-x64.tar.xz'
verify() {
    local file="$1" expected="$2" digest
    [[ -f "$file" && ! -L "$file" ]]
    digest="$(sha256sum -- "$file" | cut -d' ' -f1)"
    [[ "$digest" == "$expected" ]]
}
fetch() {
    local url="$1" file="$2" expected="$3" started
    started="$(date +%s)"
    curl --fail --location --silent --show-error --retry 0 --max-redirs 4 \
        --connect-timeout 20 --max-time 185 --proto '=https' --proto-redir '=https' \
        --output "$file" "$url" || return 1
    local digest
    digest="$(sha256sum -- "$file" | cut -d' ' -f1)" || return 1
    [[ "$digest" == "$expected" ]] || return 1
    printf 'NATIVE_DOWNLOAD {"url":"%s","sha256":"%s","bytes":%s,"download_plus_sha_seconds":%s}\n' \
        "$url" "$digest" "$(stat -c %s -- "$file")" "$(($(date +%s)-started))"
}
run_isolated() {
    local cap="$1"
    shift
    local -a timer=()
    if [[ -x /usr/bin/time ]]; then
        timer=(/usr/bin/time -f 'NATIVE_PROCESS elapsed_seconds=%e max_rss_kib=%M exit=%x')
    fi
    timeout --kill-after=5 "$cap" "${timer[@]}" env -i \
        PATH=/usr/bin:/bin LANG=C.UTF-8 HOME="$work/home" TMPDIR="$work/tmp" \
        XDG_CONFIG_HOME="$work/home/cfg" XDG_CACHE_HOME="$work/home/cache" \
        "$@"
}
if [[ "${1:-}" == '--one' ]]; then
    shift
    tool="$1"; root="$2"; here="$3"; data="$root/fixtures"; reportdir="$root/native-results"
    case "$tool" in
        freecad) files=(rect.step curved.step unit-mm.step unit-inch.step unit-meter.step unit-default.step) ;;
        blender) files=(assembly.glb assembly.obj) ;;
        *) exit 2 ;;
    esac
    present=0
    for f in "${files[@]}"; do if [[ -f "$data/$f" ]]; then present=1; fi; done
    if [[ "$present" -eq 0 ]]; then
        printf 'NATIVE_STATUS tool=%s status=BLOCKED reason=no_generated_fixtures\n' "$tool"
        exit 3
    fi
    work="$(mktemp -d "$root/native-${tool}.XXXXXXXX")"
    trap 'rm -rf -- "$work"' EXIT
    mkdir -p -- "$work/home" "$work/tmp"
    cd -- "$work"
    overall="$(date +%s)"
    if [[ "$tool" == freecad ]]; then
        archive="$root/native-inputs/freecad.AppImage"
        verify "$archive" "$freecad_digest"
        [[ -x "$archive" ]]
        started="$(date +%s)"
        run_isolated 145s "$archive" --appimage-extract >"$work/freecad-extract.log"
        echo "NATIVE_EXTRACT tool=freecad seconds=$(($(date +%s)-started))"
        usr="$work/squashfs-root/usr"
        module="$(find "$usr" -name FreeCAD.so -type f -print -quit)"
        [[ -n "$module" && -x "$usr/bin/python" ]]
        started="$(date +%s)"
        probe_rc=0
        run_isolated 110s env LD_LIBRARY_PATH="$usr/lib" PYTHONPATH="$(dirname -- "$module")" \
            PYTHONNOUSERSITE=1 QT_QPA_PLATFORM=offscreen \
            "$usr/bin/python" -B -c 'import FreeCAD, Part; import runpy, sys; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")' \
            "$here/freecad_probe.py" "$data" "$reportdir/freecad.json" || probe_rc="$?"
    else
        archive="$root/native-inputs/blender.tar.xz"
        verify "$archive" "$blender_digest"
        started="$(date +%s)"
        timeout --kill-after=5 120s tar --extract --xz --file "$archive" \
            --no-same-owner --no-same-permissions
        echo "NATIVE_EXTRACT tool=blender seconds=$(($(date +%s)-started))"
        started="$(date +%s)"
        probe_rc=0
        run_isolated 110s "$work/blender-4.5.17-linux-x64/blender" --background \
            --factory-startup --disable-autoexec --threads 2 --python-exit-code 7 \
            --python "$here/blender_probe.py" -- "$data" "$reportdir/blender.json" || probe_rc="$?"
    fi
    [[ -s "$reportdir/$tool.json" ]] || { echo "NATIVE_REPORT_MISSING tool=$tool"; exit 4; }
    echo "NATIVE_TIMING tool=$tool probe_seconds=$(($(date +%s)-started)) total_seconds=$(($(date +%s)-overall))"
    exit "$probe_rc"
fi
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || exit 2
case "${1:-}" in
    acquire)
        [[ "$#" -eq 2 || "$#" -eq 3 ]]
        selector=${3:-all}
        [[ "$selector" == all || "$selector" == freecad ]]
        mkdir -p -- "$2/native-inputs"
        inputs="$(realpath -e -- "$2/native-inputs")"
        rc=0
        if fetch "$freecad_url" "$inputs/freecad.AppImage.partial" "$freecad_digest"; then
            mv -- "$inputs/freecad.AppImage.partial" "$inputs/freecad.AppImage"
            chmod a+rx -- "$inputs/freecad.AppImage"
        else
            rm -f -- "$inputs/freecad.AppImage.partial"
            echo "NATIVE_ACQUIRE_STATUS tool=freecad status=BLOCKED"
            rc=1
        fi
        if [[ "$selector" == all ]]; then
            if fetch "$blender_url" "$inputs/blender.tar.xz.partial" "$blender_digest"; then
                mv -- "$inputs/blender.tar.xz.partial" "$inputs/blender.tar.xz"
                chmod a+r -- "$inputs/blender.tar.xz"
            else
                rm -f -- "$inputs/blender.tar.xz.partial"
                echo "NATIVE_ACQUIRE_STATUS tool=blender status=BLOCKED"
                rc=1
            fi
        fi
        exit "$rc"
        ;;
    run)
        [[ "$#" -eq 3 || "$#" -eq 4 ]]
        selector=${4:-all}
        [[ "$selector" == all || "$selector" == freecad ]]
        root="$(realpath -e -- "$2")"
        harness="$(realpath -e -- "$3")"
        mkdir -p -- "$root/native-results"
        rc=0
        tools=(freecad)
        if [[ "$selector" == all ]]; then tools+=(blender); fi
        for tool in "${tools[@]}"; do
            status=0
            bash "$harness/native_provision.sh" --one "$tool" "$root" "$harness" || status="$?"
            printf 'NATIVE_TOOL_EXIT tool=%s code=%s\n' "$tool" "$status"
            if [[ "$status" != 0 ]]; then rc=1; fi
        done
        exit "$rc"
        ;;
    *) exit 2 ;;
esac
