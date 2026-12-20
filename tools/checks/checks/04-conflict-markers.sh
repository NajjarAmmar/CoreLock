#!/usr/bin/env bash
# 4. Conflict markers left by a merge or `git stash pop` at the start of a line, in every
# tracked text file (or the staged content in pre-commit mode). Commit 91a45fa shipped
# CLAUDE.md and three docs with "Updated upstream / Stashed changes" blocks; this finds that.
. "$(dirname "$0")/../lib/common.sh"

# Seven of the same character at line start: the opening and closing markers followed by a
# space or the end of the line, the separator alone on its line. Binary files are skipped.
pattern='^(<{7}( |$)|>{7}( |$)|={7}$|\|{7}( |$))'

if [ "$CHECKS_STAGED" = 1 ]; then
  scope="staged files"
  mapfile -d '' staged < <(list_files)
  if [ "${#staged[@]}" -eq 0 ]; then pass "nothing staged"; finish; fi
  hits="$(git -C "$CHECK_ROOT" grep --cached -I -n -E "$pattern" -- "${staged[@]}" 2>/dev/null || true)"
else
  hits="$(git -C "$CHECK_ROOT" grep -I -n -E "$pattern" 2>/dev/null || true)"
  scope="tracked files"
fi
hits="$(printf '%s' "$hits" | tr -d '\r')"

if [ -z "$hits" ]; then
  pass "no conflict markers in $scope"
else
  n="$(printf '%s\n' "$hits" | wc -l | tr -d ' ')"
  fail "$n conflict marker line(s) in $scope:"
  printf '%s\n' "$hits" | cut -d: -f1,2 | head -n 40 | while read -r l; do info "$l"; done
  info "fix: open each file, keep the right side of every block, delete the marker lines"
fi
finish
