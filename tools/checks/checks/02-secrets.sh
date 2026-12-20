#!/usr/bin/env bash
# 2. Secrets in the current files and in the full git history (every branch, tag, remote
# ref and the stash), with gitleaks (same version as CI) and CoreLock's own patterns
# (lib/helpers.js). Findings show commit, file and rule: never the value.
#
# With CHECKS_STAGED=1 (pre-commit) only staged content is scanned and history is skipped.
. "$(dirname "$0")/../lib/common.sh"
need_node

# gitleaks 8.24.3: the version gitleaks/gitleaks-action v3.0.0 (pinned in ci.yml) installs
# when GITLEAKS_VERSION is not set (src/index.js at e0c47f4f). SHA-256 from the release's
# gitleaks_8.24.3_checksums.txt.
GL_VERSION=8.24.3
GL_LINUX_SHA=9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c
GL_WINDOWS_SHA=3f1a35578631dbfe633cc5b49e6c906e55ff14a4bfd7336a10fb27fe33b6dcd2
# Accepted history findings and .gitleaksignore belong to the history they describe, so both
# are read from the checked repository.
ALLOW="$CHECK_ROOT/tools/checks/secrets-allowlist.txt"

tmp="$CHECK_TMP"

gitleaks_bin() {
  local base="https://github.com/gitleaks/gitleaks/releases/download/v$GL_VERSION" dir="$CHECKS_CACHE/gitleaks-$GL_VERSION"
  case "$(os_id)" in
    linux)   local exe="$dir/gitleaks" archive="gitleaks_${GL_VERSION}_linux_x64.tar.gz" sha="$GL_LINUX_SHA" ;;
    windows) local exe="$dir/gitleaks.exe" archive="gitleaks_${GL_VERSION}_windows_x64.zip" sha="$GL_WINDOWS_SHA" ;;
    *) return 1 ;;
  esac
  # The archive's hash is pinned; the extracted binary's hash is recorded at extraction and
  # checked on every run, so a binary swapped in the cache is never run.
  if [ -f "$exe" ] && [ -f "$dir/.binary.sha256" ] && [ "$(sha256_of "$exe")" = "$(cat "$dir/.binary.sha256")" ] \
     && [ "$(sha256_of "$dir/$archive")" = "$sha" ]; then echo "$exe"; return; fi
  rm -f "$exe" "$dir/.binary.sha256"
  fetch_pinned "$base/$archive" "$sha" "$dir/$archive" || return 1
  case "$archive" in
    *.tar.gz) tar -xzf "$dir/$archive" -C "$dir" gitleaks ;;
    *.zip) unzip -oq "$dir/$archive" gitleaks.exe -d "$dir" ;;
  esac || return 1
  sha256_of "$exe" >"$dir/.binary.sha256" && echo "$exe"
}

# gitleaks runs git itself. On Windows, line-ending warnings ("LF will be replaced by CRLF") on
# git's stderr make gitleaks abort with "stderr is not empty"; core.safecrlf=false silences only
# those warnings and changes nothing that is scanned.
gl_run() { GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.safecrlf GIT_CONFIG_VALUE_0=false "$gl" "$@" 2>"$tmp/gl.err"; }
# gl_scan LABEL REPORT ARGS...: a gitleaks run that does not finish is a FAIL, never a PASS.
gl_scan() {
  local label="$1" report="$2"; shift 2
  if gl_run "$@" --redact --no-banner --exit-code 0 --log-level error --report-format json \
       --report-path "$report" "$CHECK_ROOT" && [ -f "$report" ]; then
    helper_to "${report%.json}.txt" gitleaks-summary "$report"
    show "${report%.json}.txt" "$label"
  else
    fail "$label: gitleaks could not scan: $(grep -o 'ERR.*' "$tmp/gl.err" | tail -n 1 | head -c 200)"
  fi
}

show() { # findings file, label
  if [ ! -f "$1" ]; then fail "$2: no result (scan did not run)"; return; fi
  local n; n="$(grep -c . "$1" || true)"
  if [ "$n" -eq 0 ]; then pass "$2: nothing found"; return; fi
  fail "$2: $n finding(s) (commit or file, location, rule; values are never shown)"
  head -n 50 "$1" | while IFS=$'\t' read -r a b c; do info "$a  $b  $c"; done
  [ "$n" -le 50 ] || info "... and $((n - 50)) more"
}

# --- gitleaks
if gl="$(gitleaks_bin)"; then
  if [ "$CHECKS_STAGED" = 1 ]; then
    gl_scan "gitleaks $GL_VERSION, staged changes" "$tmp/gl-staged.json" git --pre-commit --staged
  else
    info "gitleaks scans $(git -C "$CHECK_ROOT" rev-list --all --count) commits on every ref"
    gl_scan "gitleaks $GL_VERSION, full history (all refs)" "$tmp/gl-hist.json" git --log-opts="--all"
    gl_scan "gitleaks $GL_VERSION, uncommitted changes" "$tmp/gl-wt.json" git --pre-commit
  fi
else
  not_run "gitleaks $GL_VERSION could not be installed for $(uname -s) (download or SHA-256 check failed)"
fi

# --- CoreLock's own patterns (key types gitleaks names differently or misses)
helper_to "$tmp/own-files.txt" secrets-files "$CHECK_ROOT" "$CHECKS_STAGED"
show "$tmp/own-files.txt" "own patterns, $([ "$CHECKS_STAGED" = 1 ] && echo staged files || echo current files)"
if [ "$CHECKS_STAGED" != 1 ]; then
  helper_to "$tmp/own-hist.txt" secrets-history "$CHECK_ROOT" "$ALLOW"
  show "$tmp/own-hist.txt" "own patterns, full history (all refs)"
fi

if [ "$_worst" -eq 1 ]; then
  info "fix: a secret that was ever committed is leaked. Revoke or rotate it first, then remove it"
  info "from the files; rewriting history only helps after rotation (see tools/checks/README.md)."
fi
finish
