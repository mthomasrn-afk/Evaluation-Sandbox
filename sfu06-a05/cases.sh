set -euo pipefail
export LC_ALL=C
root=$PWD
if [[ "$RUNNER_OS" == Windows ]]; then
  export SFU_PY="$(cygpath -am "$root/base/.venv/Scripts/python.exe")"
  task="$root/vendor/task/task.exe"; mise="$root/vendor/mise/mise/bin/mise.exe"
else
  export SFU_PY="$root/base/.venv/bin/python"
  task="$root/vendor/task/task"; mise="$root/vendor/mise/mise/bin/mise"
fi
mk_lane() {
  local loc=$1 arm=$2
  mkdir -p "$loc"/{home,cache,state,data}
  cp "$root/base/controller.py" "$root/base/profiles.json" "$root/oracle.json" "$root/fixture.py" "$loc"
  cp -r "$root/base/deps/templates" "$loc/template copy"
  mkdir "$loc/deps"; mv "$loc/template copy" "$loc/deps/templates"
  if [[ "$arm" == task ]]; then cp "$root/Taskfile.yml" "$loc/"; fi
  if [[ "$arm" == mise ]]; then cp "$root/sfu06.mise.toml" "$loc/"; fi
  : > "$loc/empty-global.toml"; : > "$loc/empty-system.toml"
}
open_arm() {
  export BASE_PY="$SFU_PY"
  local native="$PWD"
  if [[ "$RUNNER_OS" == Windows ]]; then native="$(cygpath -am "$PWD")"; fi
  export HOME="$PWD/home" USERPROFILE="$native/home" XDG_CONFIG_HOME="$native/home" XDG_CACHE_HOME="$native/cache" XDG_STATE_HOME="$native/state" XDG_DATA_HOME="$native/data"
  export MISE_CONFIG_DIR="$native/home" MISE_CACHE_DIR="$native/cache" MISE_DATA_DIR="$native/data" MISE_STATE_DIR="$native/state"
  export MISE_OVERRIDE_CONFIG_FILENAMES=sfu06.mise.toml MISE_GLOBAL_CONFIG_FILE="$native/empty-global.toml" MISE_SYSTEM_CONFIG_FILE="$native/empty-system.toml"
  export MISE_OFFLINE=1 MISE_AUTO_INSTALL=0 MISE_TASK_RUN_AUTO_INSTALL=0 MISE_EXEC_AUTO_INSTALL=0 MISE_NOT_FOUND_AUTO_INSTALL=0 MISE_TRUSTED_CONFIG_PATHS="$native"
  export SFU_OUT=nothing.zip SFU_ARG=''
  unset MISE_ENV MISE_YES
}
discover() {
  case "$1" in
    direct) "$SFU_PY" -I -c 'import json; d=json.load(open("profiles.json")); print(json.dumps({"cp07":d["cp07"],"other_provider_registry":False},sort_keys=True))';;
    task) "$task" --dir . --taskfile ./Taskfile.yml --offline --list-all --json --no-status;;
    mise) "$mise" tasks ls --json --no-global;;
  esac
}
call_cli() {
  case "$1" in
    direct)
      if [[ "$2" == cp07 ]]; then
        if [[ -n "$SFU_ARG" ]]; then "$SFU_PY" -B controller.py cp07 "$SFU_OUT" --answers malformed.json; else "$SFU_PY" -B controller.py cp07 "$SFU_OUT"; fi
      else "$SFU_PY" -B fixture.py child; fi;;
    task) "$task" --dir . --taskfile ./Taskfile.yml --offline --force --exit-code --interactive=false --disable-fuzzy "$2";;
    mise) "$mise" run --force --skip-tools "$2";;
  esac
}
observe() {
  local arm=$1 case_id=$2 attempt=$3; shift 3
  local start=$EPOCHREALTIME end code=0
  "$@" </dev/null > "$case_id-$attempt.log" 2>&1 || code=$?
  end=$EPOCHREALTIME
  "$SFU_PY" -B fixture.py observe "$arm" "$case_id" "$attempt" "$code" "$SFU_OUT" "$start" "$end" "$case_id-$attempt.log"
}
# Separate caller: standard-library subprocess with a direct argv, no adapter or protocol.
second_caller() {
  local -a cmd
  case "$1" in
    direct) cmd=("$SFU_PY" -B controller.py cp07 "$SFU_OUT");;
    task) cmd=("$task" --dir . --taskfile ./Taskfile.yml --offline --force --exit-code --interactive=false --disable-fuzzy cp07);;
    mise) cmd=("$mise" run --force --skip-tools cp07);;
  esac
  "$SFU_PY" -I -c 'import subprocess,sys;sys.exit(subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL).returncode)' "${cmd[@]}"
}
for arm in direct task mise; do
  lane="$root/fixture paths with spaces/$arm"
  mk_lane "$lane" "$arm"
  mk_lane "$lane adverse" "$arm"
  mk_lane "$lane extension" "$arm"
  (
    cd "$lane"; open_arm
    observe "$arm" A discovery discover "$arm"
    SFU_OUT=first.zip; observe "$arm" B first call_cli "$arm" cp07
    SFU_OUT=repeat.zip; observe "$arm" B repeat call_cli "$arm" cp07
    SFU_OUT=failure-unused.zip; observe "$arm" D child call_cli "$arm" controlled-failure
    SFU_OUT=caller.zip; observe "$arm" F subprocess second_caller "$arm"
  )
  (
    cd "$lane adverse"; open_arm
    printf '%s\n' '{' > malformed.json
    SFU_ARG='--answers malformed.json'; SFU_OUT=malformed.zip; observe "$arm" C malformed call_cli "$arm" cp07
    SFU_ARG=''; mv deps/templates/cp07 deps/templates/unavailable
    SFU_OUT=unavailable.zip; observe "$arm" C missing call_cli "$arm" cp07
  )
  if [[ "$arm" != direct ]]; then
    (
      cd "$lane extension"; open_arm
      if [[ "$arm" == task ]]; then cfg=Taskfile.yml; patch="$root/extension-task.yml"; else cfg=sfu06.mise.toml; patch="$root/extension-mise.toml"; fi
      cat "$patch" >> "$cfg"
      observe "$arm" E discovery discover "$arm"
      observe "$arm" E independent call_cli "$arm" synthetic-extra
      SFU_OUT=extended.zip; observe "$arm" E incumbent call_cli "$arm" cp07
      cat "$patch" >> "$cfg"
      SFU_OUT=duplicate.zip; observe "$arm" E duplicate discover "$arm"
      observe "$arm" E duplicate-dispatch call_cli "$arm" synthetic-extra
    )
  fi
done
