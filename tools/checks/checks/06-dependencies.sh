#!/usr/bin/env bash
# 6. Known vulnerabilities in what ships: :app:osvLockfile writes the release runtime
# libraries, then osv-scanner (same pinned version as ci.yml, SHA-256 checked) scans them.
#
# Network: Gradle may download dependencies, and osv-scanner downloads the public OSV
# database for Maven (--offline-vulnerabilities --download-offline-databases), so the list of
# our dependencies is never sent anywhere. CI's job uses the online API instead.
. "$(dirname "$0")/../lib/common.sh"

OSV_VERSION=v2.6.0
OSV_LINUX_SHA=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108   # as in ci.yml
OSV_WINDOWS_SHA=e0ed7644118b717b028c249ee9d3515024e55e8510747ca08906eb96765354d6 # osv-scanner_SHA256SUMS

case "$(os_id)" in
  linux)   asset=osv-scanner_linux_amd64; sha=$OSV_LINUX_SHA; exe="$CHECKS_CACHE/osv-$OSV_VERSION/osv-scanner" ;;
  windows) asset=osv-scanner_windows_amd64.exe; sha=$OSV_WINDOWS_SHA; exe="$CHECKS_CACHE/osv-$OSV_VERSION/osv-scanner.exe" ;;
  *) not_run "no pinned osv-scanner for $(uname -s)"; finish ;;
esac
if ! fetch_pinned "https://github.com/google/osv-scanner/releases/download/$OSV_VERSION/$asset" "$sha" "$exe"; then
  not_run "osv-scanner $OSV_VERSION could not be downloaded or failed its SHA-256 check"; finish
fi
chmod +x "$exe"

if [ ! -f "$CHECK_ROOT/gradlew" ]; then not_run "no gradlew in $CHECK_ROOT"; finish; fi
log="$CHECK_TMP/gradle.log"
if ! (cd "$CHECK_ROOT" && bash ./gradlew --no-daemon -q --dependency-verification strict :app:osvLockfile) >"$log" 2>&1; then
  fail ":app:osvLockfile failed:"; tail -n 15 "$log" | while read -r l; do info "$l"; done; finish
fi
lock="$CHECK_ROOT/app/build/osv/gradle.lockfile"

out="$("$exe" scan source --offline-vulnerabilities --download-offline-databases -L "$lock" 2>&1)"
rc=$?
# The scanner's own count (the lockfile also has non-package lines).
pkgs="$(printf '%s\n' "$out" | grep -oE 'found [0-9]+ packages' | grep -oE '[0-9]+' | head -n 1)"
db="$(printf '%s\n' "$out" | grep -c 'Loaded Maven local db')"
[ "$db" -ge 1 ] || { fail "osv-scanner did not load its offline Maven database: result not trusted"; finish; }
case "$rc" in
  0) pass "osv-scanner $OSV_VERSION: no known vulnerabilities in $pkgs release packages" ;;
  1) fail "osv-scanner $OSV_VERSION: known vulnerabilities in release packages:"
     printf '%s\n' "$out" | grep -E '^\|' | head -n 40 | while read -r l; do info "$l"; done
     info "fix: upgrade the library (ask the owner first, CLAUDE.md §1.4), or excuse it with a"
     info "reason and an end date in an osv-scanner.toml next to the lockfile" ;;
  *) fail "osv-scanner did not complete (exit $rc):"
     printf '%s\n' "$out" | tail -n 5 | while read -r l; do info "$l"; done ;;
esac
finish
