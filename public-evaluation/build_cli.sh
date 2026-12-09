#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
export PATH=/work/rust/bin:/usr/bin:/bin
export CARGO_HOME=/work/cargo-home
export CARGO_TARGET_DIR=/work/target
export CARGO_INCREMENTAL=0
export TMPDIR=/work/tmp
export LC_ALL=C.UTF-8
cd /work/source
rustc --version
cargo --version
start=$(date +%s%N)
if [[ -x /usr/bin/time ]]; then measure=(/usr/bin/time -f 'BUILD_RESOURCE elapsed_s=%e max_rss_KiB=%M'); else measure=(); fi
"${measure[@]}" cargo build --offline --locked -j 2 \
  --config 'source.crates-io.replace-with="checked-vendor"' \
  --config 'source.checked-vendor.directory="/work/vendor"' \
  --release -p sculta-cli
printf 'BUILD_WALL_MS %s\n' "$((($(date +%s%N)-start)/1000000))"
sha256sum /work/target/release/sculta
/work/target/release/sculta --version
