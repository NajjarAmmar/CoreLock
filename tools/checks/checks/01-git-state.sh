#!/usr/bin/env bash
# 1. Git state: branch, clean tree, ahead/behind its upstream (as of the last fetch: this
# check uses no network), and untracked files that look sensitive (one `git add -A` away
# from being committed).
. "$(dirname "$0")/../lib/common.sh"

g() { git -C "$CHECK_ROOT" "$@"; }

if ! g rev-parse --git-dir >/dev/null 2>&1; then fail "$CHECK_ROOT is not a git repository"; finish; fi

branch="$(g branch --show-current)"
if [ -z "$branch" ]; then warn "detached HEAD at $(g rev-parse --short HEAD)"; else pass "branch: $branch at $(g rev-parse --short HEAD)"; fi

changes="$(g status --porcelain=v1 --untracked-files=no | wc -l | tr -d ' ')"
if [ "$changes" -eq 0 ]; then pass "no uncommitted changes to tracked files"
else warn "$changes tracked file(s) changed but not committed (git status)"; fi

if [ -n "$branch" ] && up="$(g rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null)"; then
  read -r ahead behind < <(g rev-list --left-right --count "HEAD...$up")
  if [ "$behind" -gt 0 ]; then warn "$behind commit(s) behind $up as of the last fetch: update before starting work"
  else pass "up to date with $up as of the last fetch ($ahead ahead)"; fi
  last="$(g log -1 --format=%cr "$up" 2>/dev/null)"
  info "newest commit on $up: $last (run git fetch to refresh)"
elif [ -n "$branch" ]; then
  warn "branch $branch has no upstream: ahead/behind unknown"
fi

# Same names the secret check refuses in history, plus common private exports.
sensitive='(\.(jks|keystore|p12|pfx|pk8|pepk|pem|key|der|crt|mobileprovision)$|(^|/)\.env(\..*)?$|google-services\.json$|release-signing[^/]*\.properties$|(^|/)(keystore|key|signing|local)\.properties$|(^|/)\.claude/settings\.local\.json$|(^|/)id_(rsa|ed25519|ecdsa)$|(^|/)(\.?secrets?|credentials|client_secret[^/]*|[^/]*[-_.]?token)(\.(json|txt|properties|ya?ml|env|ini|xml))?$|\.hprof$|\.pcap(ng)?$)'
untracked="$(g ls-files --others --exclude-standard | grep -Ei "$sensitive" | grep -vi template || true)"
if [ -n "$untracked" ]; then
  fail "untracked file(s) that look sensitive and are not ignored:"
  printf '%s\n' "$untracked" | while read -r f; do info "$f"; done
  info "fix: add a rule to .gitignore, or move the file out of the repository"
else
  n="$(g ls-files --others --exclude-standard | wc -l | tr -d ' ')"
  pass "no sensitive-looking untracked files ($n untracked in total)"
fi

finish
