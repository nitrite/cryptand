#!/usr/bin/env bash
# Release gate (PLAN.md M0.2). Usage: tools/gate.sh quick|full
# Exits non-zero on the first failing stage; prints the time per stage.
# Not gated on purpose: cargo fmt, clippy style lints.
set -uo pipefail
# The Dart suite runs in one process and its 13 §8 "full sidecar" test alone
# holds 65 readers (two descriptors each): past macOS's default 256 the test
# runner dies of EMFILE and hangs instead of exiting.
ulimit -n 4096 2>/dev/null || true
mode="${1:-}"; [[ $mode == quick || $mode == full ]] || { echo "usage: $0 quick|full" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ref="$root/reference"
# Every stage's temporary files go here and are deleted at the end: a process
# killed by a test cannot clean up after itself, and thousands filled a disk.
TMPDIR="$(mktemp -d)"; export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT

stage() {  # stage <name> <dir> <cmd...>
  local name=$1 dir=$2; shift 2
  printf '\n\033[1m== %s\033[0m\n' "$name"
  local t0=$SECONDS
  if (cd "$dir" && "$@"); then
    printf '   \033[32mok\033[0m   %s (%ds)\n' "$name" $((SECONDS - t0))
  else
    printf '   \033[31mFAIL\033[0m %s (%ds)\n' "$name" $((SECONDS - t0)); exit 1
  fi
}
# Stages whose tooling lands in a later milestone. Loud, so a missing control is visible.
pending() { printf '\n\033[33m== PENDING %s — not built yet (%s)\033[0m\n' "$1" "$2"; }

stage "rust test (debug)"   "$ref/rust" cargo test --workspace -q --features cryptand/harness
stage "rust test (release)" "$ref/rust" cargo test --workspace --release -q --features cryptand/harness
stage "rust clippy"         "$ref/rust" cargo clippy -q --workspace --all-targets -- -D clippy::correctness -D clippy::suspicious
stage "oplog_gen tests"     "$ref/rust" cargo test -q -p cryptand --features harness --bin oplog_gen
stage "java verify"         "$ref/java" env JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=$TMPDIR" mvn -B -q verify  # macOS Java ignores TMPDIR
stage "dart analyze"        "$ref/dart/cryptand" dart analyze --fatal-infos
stage "dart test"           "$ref/dart/cryptand" dart test
stage "interop"             "$root" "$ref/conformance/interop/run.sh"
stage "multiproc (3x3)"     "$root" python3 -I "$ref/conformance/interop/multiproc.py"

stage "oplog regress (rust)" "$ref/rust" sh -c 'cargo build -q --release -p cryptand --features harness --bin oplog_check && target/release/oplog_check ../conformance/oplog/regress/*.jsonl'
stage "oplog regress (java)" "$ref/java" mvn -B -q test -Djacoco.skip=true -Dtest=OplogCheckTest
stage "oplog regress (dart)" "$ref/dart/cryptand" dart test test/oplog_check_test.dart
stage "oplog hop (3 langs)"  "$root" sh -c 'tools/oplog_hop.sh --logs reference/conformance/oplog/hop/*.jsonl'
[[ -d $ref/conformance/files/fuzz-regress ]] || pending "fuzz regress replay" "M3.5"

if [[ $mode == full ]]; then
  stage "security attack (3x3)" "$root" python3 -I tools/security_attack.py
  stage "fuzz 60 s/target"      "$ref/rust/cryptand" "$root/tools/fuzz.sh" 60
  pending "scale rung 10^6" "M6.1"
  for l in rust java dart; do
    stage "kill -9 x200 ($l)"  "$root" python3 -I tools/torture.py "$l" 1 201
  done
fi
printf '\n\033[32mgate %s: green (%ds)\033[0m\n' "$mode" "$SECONDS"
