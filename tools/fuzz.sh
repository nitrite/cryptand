#!/usr/bin/env bash
# Every fuzz target for SECONDS each, four at a time. Usage: tools/fuzz.sh [SECONDS]
# New inputs go to a scratch corpus; fuzz/corpus (git-ignored) only seeds the
# run, and the file targets also start from the conformance files.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../reference/rust/cryptand" || exit 1
cargo +nightly fuzz build || exit 1
export SECS="${1:-60}" S; S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
one() {
  mkdir -p "$S/$1" "fuzz/corpus/$1"
  local seeds=("fuzz/corpus/$1"); [[ $1 == open_* ]] && seeds+=(../../conformance/files)
  if cargo +nightly fuzz run "$1" "$S/$1" "${seeds[@]}" -- -max_total_time="$SECS" -timeout=30 >"$S/$1.log" 2>&1; then
    echo "ok   $1 $(grep -ao "^#[0-9]*.DONE.*" "$S/$1.log" | tr '\t' ' ')"
  else
    echo "FAIL $1"; tail -40 "$S/$1.log"; return 1
  fi
}
export -f one
ls fuzz/fuzz_targets | sed 's/\.rs$//' | grep -v common | xargs -P 4 -I{} bash -c 'one {}'
