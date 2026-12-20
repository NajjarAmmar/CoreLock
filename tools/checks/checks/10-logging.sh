#!/usr/bin/env bash
# 10. Logging: no Log.w/Log.e/Log.wtf (they stay in release builds; v/d/i are stripped by R8)
# that writes an exception, its message, or a host, IP address, URL or package name.
#
# The exception part is the Semgrep rule log-exception-in-release (tools/semgrep), redone with
# grep so the pre-commit hook stays fast. It reads one line at a time: a call spread over
# several lines is caught by check 5 (Semgrep), not here.
. "$(dirname "$0")/../lib/common.sh"

exc='Log\.(w|e|wtf)\(.*",[[:space:]]*[A-Za-z_][A-Za-z0-9_.?]*[[:space:]]*\)'
msg='Log\.(w|e|wtf)\(.*\.(message|localizedMessage|stackTraceToString\(\))'
# Interpolated variables whose names say they hold a network or app identity.
who='Log\.(w|e|wtf)\(.*\$\{?[A-Za-z0-9_.?]*\b([Hh]ost|[Hh]ost[Nn]ame|[Dd]omain|[Ss]ni|[Ss]erver[Nn]ame|[Ii]p|[Ii]p[Aa]ddress|[Aa]ddress|[Aa]ddr|[Dd]st[Ii]p|[Ss]rc[Ii]p|[Rr]emote[Ii]p|[Pp]ackage[Nn]ame|[Pp]kg|[Pp]kg[Nn]ame|[Uu]rl|[Uu]ri)\b'

mapfile -d '' all < <(list_files)
kt=()
for f in "${all[@]}"; do
  case "$f" in app/src/main/*.kt|app/src/enterprise/*.kt) kt+=("$f") ;; esac
done
if [ "${#kt[@]}" -eq 0 ]; then pass "no app Kotlin files to check"; finish; fi

grep_files() { # pattern
  if [ "$CHECKS_STAGED" = 1 ]; then
    git -C "$CHECK_ROOT" grep --cached -n -E "$1" -- "${kt[@]}" 2>/dev/null
  else
    git -C "$CHECK_ROOT" grep -n -E "$1" -- "${kt[@]}" 2>/dev/null
  fi
}

found=0
report() { # label pattern
  local hits; hits="$(grep_files "$2" || true)"
  [ -n "$hits" ] || return 0
  found=1
  fail "$1:"
  printf '%s\n' "$hits" | cut -d: -f1,2 | head -n 30 | while read -r l; do info "$l"; done
}
report "Log.w/e writes an exception (stack trace in release logcat)" "$exc"
report "Log.w/e writes an exception message" "$msg"
report "Log.w/e writes a host, IP, URL or package name (CLAUDE.md §4.3)" "$who"

if [ "$found" = 0 ]; then
  pass "no Log.w/e with an exception, its message, a host, IP, URL or package (${#kt[@]} files)"
else
  info "fix: log the exception's class only, e.g. \"... failed: \${e.javaClass.simpleName}\";"
  info "never the value of a host, address or package"
fi
finish
