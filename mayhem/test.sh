#!/usr/bin/env bash
#
# mayhem/test.sh — RUN fast_rsync's behavioral oracle (built by mayhem/build.sh) and
# emit a CTRF summary. The oracle asserts signature/diff/apply round-trip behavior
# with known-answer checks (self-contained, no external C librsync), so a PATCH that
# no-ops the crate FAILS here. This script only RUNS the pre-built binary.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

ORACLE=/mayhem/oracle
if [ ! -x "$ORACLE" ]; then
  echo "ERROR: oracle binary $ORACLE missing — build.sh should have produced it" >&2
  emit_ctrf "fast_rsync-oracle" 0 1 0
  exit 1
fi

OUT="$("$ORACLE"; echo "EXIT=$?")"
echo "$OUT"
rc="$(printf '%s\n' "$OUT" | sed -n 's/^EXIT=//p' | tail -1)"

passed="$(printf '%s\n' "$OUT" | grep -c '^PASS ')"
failed="$(printf '%s\n' "$OUT" | grep -c '^FAIL ')"

# Guard: if the binary crashed before printing lines, treat as a failure.
if [ "$((passed + failed))" -eq 0 ]; then
  echo "ERROR: oracle produced no PASS/FAIL lines (rc=$rc)" >&2
  emit_ctrf "fast_rsync-oracle" 0 1 0
  exit 1
fi

emit_ctrf "fast_rsync-oracle" "$passed" "$failed" 0
