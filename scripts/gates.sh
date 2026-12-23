#!/usr/bin/env bash
# Run all chainpq quality gates. Exit non-zero on first hard failure.
# Usage: bash scripts/gates.sh [coverage_min]
# Runs against the Go module in the current directory; CI and `make gates-all`
# invoke it once from the root and once from inside each adapters/<chain>.
set -uo pipefail

COV_MIN="${1:-90.0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAIL=0
hr() { printf '\n==== %s ====\n' "$1"; }

hr "gofmt"
FMT="$(gofmt -l . || true)"
if [ -n "$FMT" ]; then echo "UNFORMATTED:"; echo "$FMT"; FAIL=1; else echo "PASS"; fi

hr "go vet"
go vet ./... || FAIL=1

hr "go mod tidy -diff"
# Capture stdout only; stderr carries `go: downloading X` progress lines on a
# cold module cache (e.g. a fresh CI runner), which are not a tidy diff and
# must not trip this check. The diff itself goes to stdout. The exit code
# surfaces any genuine tidy-level error (network, bad module), separately.
OUT="$(go mod tidy -diff 2>/dev/null)"; RC=$?
if [ "$RC" -ne 0 ]; then echo "go mod tidy -diff failed (exit $RC)"; FAIL=1
elif [ -n "$OUT" ]; then echo "STALE go.mod / go.sum (run go mod tidy):"; echo "$OUT"; FAIL=1
else echo "PASS"; fi

hr "golangci-lint"
if command -v golangci-lint >/dev/null; then golangci-lint run ./... || FAIL=1; else echo "MISSING golangci-lint (gap)"; FAIL=1; fi

hr "gocyclo -over 6"
if command -v gocyclo >/dev/null; then OUT="$(gocyclo -over 6 . | grep -v '_test.go' || true)"; [ -n "$OUT" ] && { echo "$OUT"; FAIL=1; } || echo "PASS"; else echo "MISSING gocyclo (gap)"; FAIL=1; fi

hr "gocognit -over 8"
if command -v gocognit >/dev/null; then OUT="$(gocognit -over 8 . | grep -v '_test.go' || true)"; [ -n "$OUT" ] && { echo "$OUT"; FAIL=1; } || echo "PASS"; else echo "MISSING gocognit (gap)"; FAIL=1; fi

hr "go test"
go test ./... || FAIL=1

hr "go test -race"
go test -race ./... || FAIL=1

# The build-tagged end-to-end tests (//go:build e2e) are not part of `./...`.
# Only the root module has an e2e/ package; adapter modules skip this step.
hr "go test -race -tags=e2e ./e2e/"
if [ -d e2e ]; then go test -race -tags=e2e ./e2e/ || FAIL=1; else echo "SKIP (no e2e/ in this module)"; fi

# Every Fuzz* target must have a persisted seed corpus under testdata/fuzz/.
hr "fuzz corpus persisted"
bash "$SCRIPT_DIR/check-fuzz-corpus.sh" . || FAIL=1

hr "coverage >= ${COV_MIN}% per package"
go test -coverprofile=cover.out ./... >/dev/null 2>&1 || true
# Read coverage via a process substitution (not a pipe) so a LOW COVERAGE
# finding sets FAIL in THIS shell — a piped `while` runs in a subshell and its
# FAIL assignment would be lost, which is why coverage previously only warned.
# examples/* and cmd/* are main packages with no library tests (0% by design;
# examples are exercised through the e2e layer, cmd/* are thin shims over
# internal library packages that are themselves tested at >= COV_MIN%) and are
# excluded.
COV_LOW=0
while read -r line; do
  case "$line" in */examples/*|*/cmd/*) continue ;; esac
  pct="$(echo "$line" | sed -n 's/.*coverage: \([0-9.]*\)%.*/\1/p')"
  [ -z "$pct" ] && continue
  if awk -v p="$pct" -v m="$COV_MIN" 'BEGIN{ exit !(p+0 < m+0) }'; then
    echo "LOW COVERAGE: $line"
    COV_LOW=1
  fi
done < <(go test -cover ./... 2>/dev/null)
if [ "$COV_LOW" -eq 0 ]; then echo "PASS"; else FAIL=1; fi

hr "govulncheck"
if command -v govulncheck >/dev/null; then govulncheck ./... || FAIL=1; else echo "MISSING govulncheck (gap)"; FAIL=1; fi

hr "VERDICT"
[ "$FAIL" -eq 0 ] && echo "GATE PASS" || echo "GATE FAIL"
exit "$FAIL"
