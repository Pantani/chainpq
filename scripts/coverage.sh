#!/usr/bin/env bash
# Generate Go coverage profiles for the root module and every adapter submodule,
# one <out_dir>/coverage-<module>.out per module, for upload to a coverage
# service (Codecov). This mirrors scripts/gates.sh, which already enforces a
# per-package minimum per module; here we only emit the raw profiles so the
# headline figure is computed from real unit tests, not benchmarks.
#
# Usage: bash scripts/coverage.sh [out_dir]   (out_dir defaults to ./coverage)
set -euo pipefail

OUT_DIR="${1:-coverage}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

gen() {
  dir="$1"
  name="$2"
  echo "==== coverage: $name ($dir) ===="
  (cd "$dir" && go test -covermode=atomic -coverprofile="$OUT_DIR/coverage-$name.out" ./...)
}

gen "$ROOT" root

for mod in "$ROOT"/adapters/*/go.mod; do
  [ -e "$mod" ] || continue
  d="$(dirname "$mod")"
  gen "$d" "adapter-$(basename "$d")"
done

echo "==== wrote profiles to $OUT_DIR ===="
ls -1 "$OUT_DIR"
