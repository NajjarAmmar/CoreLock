#!/usr/bin/env bash
# 12. AI agent settings: the shared .claude/settings.json is valid JSON with deny rules only
# (no allow rules, hooks, environment or MCP servers forced on every contributor), and the
# personal .claude/settings.local.json is neither tracked nor committable.
. "$(dirname "$0")/../lib/common.sh"
need_node

shared="$CHECK_ROOT/.claude/settings.json"
if [ -f "$shared" ]; then
  helper_to "$CHECK_TMP/settings.txt" agent-settings "$shared"
  out="$(cat "$CHECK_TMP/settings.txt")"
  fails="$(printf '%s\n' "$out" | awk -F'\t' '$1=="FAIL"')"
  n="$(printf '%s\n' "$out" | awk -F'\t' '$1=="DENY"{print $2}')"
  if [ -n "$fails" ]; then
    fail ".claude/settings.json:"; printf '%s\n' "$fails" | while IFS=$'\t' read -r _ m; do info "$m"; done
    info "fix: keep only permissions.deny in the shared file; personal settings go in settings.local.json"
  else
    pass ".claude/settings.json is valid JSON with $n deny rules and nothing else"
  fi
else
  warn "no .claude/settings.json: AI agents run without the shared deny rules (CLAUDE.md §1.1)"
fi

if git -C "$CHECK_ROOT" ls-files --error-unmatch .claude/settings.local.json >/dev/null 2>&1; then
  fail ".claude/settings.local.json is tracked: git rm --cached .claude/settings.local.json"
elif git -C "$CHECK_ROOT" check-ignore -q --no-index .claude/settings.local.json; then
  pass ".claude/settings.local.json is not tracked and is ignored"
else
  fail ".claude/settings.local.json is not ignored: add it to .gitignore"
fi

other="$(git -C "$CHECK_ROOT" ls-files .claude | grep -v '^\.claude/settings\.json$' || true)"
if [ -n "$other" ]; then
  warn "other tracked files under .claude/ (only settings.json is meant to be shared):"
  printf '%s\n' "$other" | while read -r f; do info "$f"; done
fi
finish
