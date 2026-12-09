#!/usr/bin/env bash
# Enforce the "fuzzing with persisted corpus" gate: every `func Fuzz*(f *testing.F)`
# must have a non-empty seed corpus directory `testdata/fuzz/<Target>/` beside its
# test file, holding files in Go's native corpus format, and those files must be
# committable (tracked, or at least not git-ignored).
#
# Usage: bash scripts/check-fuzz-corpus.sh [module_dir]
#
# Checks ONE Go module (default: the current directory) and does not descend
# into nested modules, so run it once per module, the same way scripts/gates.sh
# is run. Exits 1 listing every target that fails.
set -uo pipefail

ROOT="${1:-.}"
cd "$ROOT" || { echo "check-fuzz-corpus: cannot cd to $ROOT" >&2; exit 2; }

HEADER='go test fuzz v1'
IN_GIT=0
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then IN_GIT=1; fi

# corpus_files prints the corpus files of one directory that exist on disk and
# that git would accept (tracked, or untracked but not ignored). Outside a git
# work tree it falls back to plain files on disk.
corpus_files() {
  local dir="$1" f
  [ -d "$dir" ] || return 0
  if [ "$IN_GIT" -eq 1 ]; then
    git ls-files --cached --others --exclude-standard -- "$dir" | while IFS= read -r f; do
      [ -f "$f" ] && printf '%s\n' "$f"
    done
  else
    find "$dir" -type f
  fi
}

FAIL=0
TARGETS=0
FILES=0

# Every *_test.go of this module: skip nested modules (a sub-directory with its
# own go.mod), VCS metadata and testdata trees.
while IFS= read -r testfile; do
  pkgdir="$(dirname "$testfile")"
  # Target names declared in this file, e.g. `func FuzzVerify(f *testing.F) {`.
  names="$(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*\*testing\.F).*/\1/p' "$testfile")"
  for name in $names; do
    TARGETS=$((TARGETS + 1))
    dir="$pkgdir/testdata/fuzz/$name"
    count=0
    while IFS= read -r corpus; do
      [ -z "$corpus" ] && continue
      count=$((count + 1))
      if [ "$(head -n 1 "$corpus")" != "$HEADER" ]; then
        echo "BAD CORPUS FILE (first line is not '$HEADER'): $corpus"
        FAIL=1
      fi
    done < <(corpus_files "$dir")
    FILES=$((FILES + count))
    if [ "$count" -eq 0 ]; then
      echo "MISSING CORPUS: $name ($testfile) has no committable file under $dir/"
      FAIL=1
    fi
  done
done < <(find . \
  \( -path './.git' -o -name testdata \) -prune -o \
  -type d ! -path . -exec sh -c 'test -e "$1/go.mod"' _ {} \; -prune -o \
  -type f -name '*_test.go' -print | sort)

if [ "$FAIL" -ne 0 ]; then
  echo "fuzz corpus check FAILED: add seed inputs under testdata/fuzz/<Target>/ (see 'go help testflag', -fuzz)"
  exit 1
fi
echo "fuzz corpus OK ($TARGETS targets, $FILES corpus files)"
