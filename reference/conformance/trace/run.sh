#!/usr/bin/env bash
# Trace conformance (PLAN N2, README.md): every implementation replays each
# vector's op-log and must print its `.trace` byte for byte.
#
#   run.sh                 check every vectors/*.jsonl against its .trace
#   run.sh --record IMPL   (re)write each .trace from IMPL (rust|java|dart)
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ref="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

(cd "$ref/rust" && cargo build -q --release -p cryptand --features harness --bin oplog_check) || exit 1
(cd "$ref/java" && mvn -B -q test-compile -Djacoco.skip=true &&
  mvn -B -q dependency:build-classpath -Dmdep.outputFile="$work/cp" -Dmdep.includeScope=test) || exit 1
(cd "$ref/dart/cryptand" && dart compile exe test/oplog_check_test.dart -o "$work/oplog_dart" >/dev/null) || exit 1
jcp="$ref/java/target/classes:$ref/java/target/test-classes:$(cat "$work/cp")"
# Windows: java.exe wants native paths joined by `;`, as Maven wrote $work/cp.
if command -v cygpath >/dev/null; then
  jcp="$(cygpath -w "$ref/java/target/classes");$(cygpath -w "$ref/java/target/test-classes");$(cat "$work/cp")"
fi

trace() {
  case "$1" in
    rust) "$ref/rust/target/release/oplog_check" --trace "$2" ;;
    java) java -cp "$jcp" org.dizitart.cryptand.lsm.OplogCheckTest --trace "$2" ;;
    dart) "$work/oplog_dart" --trace "$2" ;;
  esac | tr -d '\r' # Windows stdout may end lines in CRLF
}

shopt -s nullglob
logs=("$here"/vectors/*.jsonl)
if [[ "${1:-}" == --record ]]; then
  for l in ${logs[@]+"${logs[@]}"}; do trace "$2" "$l" > "${l%.jsonl}.trace" || exit 1; done
  echo "recorded ${#logs[@]} traces from $2"
  exit 0
fi
fail=0
for l in ${logs[@]+"${logs[@]}"}; do
  for impl in rust java dart; do
    if trace "$impl" "$l" > "$work/got" && cmp -s "$work/got" "${l%.jsonl}.trace"; then
      echo "ok   $impl $(basename "$l")"
    else
      echo "FAIL $impl $(basename "$l"): $(diff "${l%.jsonl}.trace" "$work/got" | head -1 | cut -c1-80)"
      fail=1
    fi
  done
done
echo "trace vectors: ${#logs[@]}, $([[ $fail == 0 ]] && echo pass || echo FAIL)"
exit $fail
