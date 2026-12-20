#!/usr/bin/env bash
# 11. Documentation links: every relative link and #anchor in README.md, CLAUDE.md and the
# Markdown files under docs/ resolves to a file and heading that exist. Web links are not
# fetched (no network).
. "$(dirname "$0")/../lib/common.sh"
need_node

mapfile -t md < <(git -C "$CHECK_ROOT" ls-files -- README.md CLAUDE.md 'docs/*.md' 'docs/**/*.md' | sort -u)
if [ "${#md[@]}" -eq 0 ]; then pass "no Markdown files to check"; finish; fi

helper_to "$CHECK_TMP/links.txt" links "$CHECK_ROOT" "${md[@]}"
out="$(cat "$CHECK_TMP/links.txt")"
total="$(printf '%s\n' "$out" | awk -F'\t' '$1=="TOTAL"{print $2}')"
bad="$(printf '%s\n' "$out" | awk -F'\t' '$1!="TOTAL"')"
if [ -z "$bad" ]; then
  pass "$total relative links in ${#md[@]} files all resolve"
else
  fail "$(printf '%s\n' "$bad" | wc -l | tr -d ' ') broken link(s) out of $total:"
  printf '%s\n' "$bad" | head -n 40 | while IFS=$'\t' read -r where link why; do info "$where  $link  ($why)"; done
  info "fix: point the link at the file's current path or heading; for an archived file, use docs/archive/"
fi
finish
