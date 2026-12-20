set -euo pipefail
export LC_ALL=C
start=$EPOCHREALTIME
python -I -c 'import platform,sys; print("RUNTIME",sys.version,platform.system(),platform.machine()); assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ("amd64","x86_64")'
mkdir -p acquired vendor
while read -r target sha url; do
  if [[ "$target" != both && "$target" != "$RUNNER_OS" ]]; then continue; fi
  file="acquired/${url##*/}"
  curl -fLsS --retry 1 --max-time 180 -o "$file" "$url"
  python -B fixture.py verify "$file" "$sha"
done < dependencies.txt
factory=$(printf '%s\n' acquired/SF-AUTH-02_Functional_Copier_Integrated_*.zip)
python -m zipfile -e "$factory" base
if [[ "$RUNNER_OS" == Windows ]]; then
  tooldest=vendor/task
  python -m zipfile -e acquired/task_windows_amd64.zip "$tooldest"
  python -m zipfile -e acquired/mise-v2026.12.13-windows-x64.zip vendor/mise
else
  mkdir -p vendor/task vendor/mise
  tar xf acquired/task_linux_amd64.tar.gz -C vendor/task
  tar xf acquired/mise-v2026.12.13-linux-x64.tar.xz -C vendor/mise
fi
(cd base; python -B setup_native.py)
printf 'SETUP_CLOCK %s %s\n' "$start" "$EPOCHREALTIME"
