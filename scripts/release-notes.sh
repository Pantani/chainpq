#!/usr/bin/env bash
# Print the CHANGELOG.md section for a release tag, for use as the GitHub
# Release body. Repository-relative links are made absolute at that tag, because
# they do not resolve on a release page.
#
# Fails if the section is missing or empty, so a tag cannot be published before
# its changelog is cut.
#
# Usage: bash scripts/release-notes.sh v0.2.0
set -euo pipefail

TAG="${1:?usage: release-notes.sh <tag>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BLOB="https://github.com/Pantani/chainpq/blob/$TAG"

# From the "## [x.y.z]" heading, exclusive, to the next "## [" heading or the
# link references at the end of the file.
NOTES="$(awk -v head="## [${TAG#v}]" '
  index($0, head) == 1 { on = 1; next }
  on && (/^## \[/ || /^\[[^]]+\]: /) { exit }
  on { print }
' "$ROOT/CHANGELOG.md")"

if ! [[ "$NOTES" =~ [^[:space:]] ]]; then
  echo "release-notes: CHANGELOG.md has no content for $TAG" >&2
  exit 1
fi

# Leaves absolute URLs and in-page anchors alone.
printf '%s\n' "$NOTES" | sed -E "s|\]\(([^):#][^):]*)\)|](${BLOB}/\1)|g"
