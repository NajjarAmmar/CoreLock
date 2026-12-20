#!/usr/bin/env bash
# 8. GitHub workflows: every action pinned to a full commit SHA, read-only permissions unless
# CLAUDE.md §11 approves a write, persist-credentials: false on every checkout, and no
# pull_request_target. Approved exceptions: tools/checks/workflow-allowlist.txt.
. "$(dirname "$0")/../lib/common.sh"
need_node

shopt -s nullglob
files=("$CHECK_ROOT"/.github/workflows/*.yml "$CHECK_ROOT"/.github/workflows/*.yaml)
if [ "${#files[@]}" -eq 0 ]; then pass "no workflows"; finish; fi

helper_to "$CHECK_TMP/wf.txt" workflows "$CHECKS_DIR/workflow-allowlist.txt" "${files[@]}"
out="$(cat "$CHECK_TMP/wf.txt")"
fails="$(printf '%s\n' "$out" | awk -F'\t' '$1=="FAIL"')"
notes="$(printf '%s\n' "$out" | awk -F'\t' '$1=="NOTE"')"
if [ -n "$fails" ]; then
  fail "$(printf '%s\n' "$fails" | wc -l | tr -d ' ') workflow problem(s):"
  printf '%s\n' "$fails" | while IFS=$'\t' read -r _ where msg; do info "$where  $msg"; done
  info "fix: pin with the full SHA and a version comment; keep permissions read; set"
  info "persist-credentials: false; an approved exception goes in workflow-allowlist.txt"
else
  pass "${#files[@]} workflows: actions pinned to SHAs, permissions minimal, credentials not kept"
fi
printf '%s\n' "$notes" | while IFS=$'\t' read -r _ where msg; do [ -n "$where" ] && info "$where  $msg"; done
finish
