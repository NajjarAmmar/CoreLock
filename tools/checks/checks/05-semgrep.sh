#!/usr/bin/env bash
# 5. Semgrep with tools/semgrep/corelock-rules.yml, in Docker, with no network and metrics
# off. FAIL on any hit not in the accepted table of tools/semgrep/README.md (each row gives
# how many hits it accepts, so a second hit of the same kind in the same file still fails).
. "$(dirname "$0")/../lib/common.sh"
need_node

# semgrep/semgrep 1.189.0, pinned by digest (the image used for the 2026-12-20 scans).
IMAGE="semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"
RULES_DIR="$TOOLKIT_ROOT/tools/semgrep"
README="$RULES_DIR/README.md"

if ! have docker || ! docker info >/dev/null 2>&1; then
  not_run "Docker is not available or not running (Semgrep runs in a container)"; finish
fi

targets=()
for d in app/src/main app/src/enterprise; do [ -d "$CHECK_ROOT/$d" ] && targets+=("$d"); done
if [ "${#targets[@]}" -eq 0 ]; then not_run "no app/src/main or app/src/enterprise in $CHECK_ROOT"; finish; fi

tmp="$CHECK_TMP"
# The image is pulled once (the only network use); the scan itself runs with --network none.
# Only app/src is mounted: sharing the whole repository (build output included) with Docker made
# the same scan about eight times slower on Windows.
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull -q "$IMAGE" >/dev/null || { not_run "could not pull $IMAGE"; finish; }
# MSYS_NO_PATHCONV: Git Bash must not rewrite the /src and /rules container paths.
MSYS_NO_PATHCONV=1 docker run --rm --network none -e SEMGREP_SEND_METRICS=off \
  -v "$(host_path "$CHECK_ROOT/app/src"):/src/app/src:ro" -v "$(host_path "$RULES_DIR"):/rules:ro" -w /src \
  "$IMAGE" semgrep scan --config /rules/corelock-rules.yml --metrics=off --disable-version-check \
  --json --quiet "${targets[@]}" >"$tmp/semgrep.json" 2>"$tmp/semgrep.err"
rc=$?
# Semgrep exits 0 (no findings) or 1 (findings); anything else is a failed scan.
if [ "$rc" -gt 1 ] || [ ! -s "$tmp/semgrep.json" ]; then
  fail "Semgrep did not complete (exit $rc): $(head -c 300 "$tmp/semgrep.err")"; finish
fi

helper_to "$tmp/judge.txt" semgrep-judge "$tmp/semgrep.json" "$README"
total="$(awk -F'\t' '$1=="TOTAL"{print $2}' "$tmp/judge.txt")"
new="$(awk -F'\t' '$1=="NEW"||$1=="ERROR"' "$tmp/judge.txt")"
stale="$(awk -F'\t' '$1=="STALE"' "$tmp/judge.txt")"
if [ -n "$new" ]; then
  fail "Semgrep: hit(s) not in the accepted table ($total hits in total):"
  printf '%s\n' "$new" | while IFS=$'\t' read -r _ rule where; do info "$rule  $where"; done
  info "fix: change the code; only if the hit is a proven false positive, add it to the"
  info "table in tools/semgrep/README.md with the reason (owner's review)"
else
  pass "Semgrep: $total hit(s), all in the accepted table of tools/semgrep/README.md"
fi
if [ -n "$stale" ]; then
  warn "accepted table lists more hits than were found (fixed code, or the table is out of date):"
  printf '%s\n' "$stale" | while IFS=$'\t' read -r _ rule where; do info "$rule  $where"; done
fi
finish
