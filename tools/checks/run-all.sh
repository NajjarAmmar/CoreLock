#!/usr/bin/env bash
# CoreLock security checks: one command for all of them. See tools/checks/README.md.
#
#   bash tools/checks/run-all.sh                 all 12 checks (about a minute: Gradle, Docker)
#   bash tools/checks/run-all.sh --fast          the quick ones (1 2 3 4 8 10 11 12; history scan included)
#   bash tools/checks/run-all.sh --staged        what the pre-commit hook runs: 2 4 10 on staged files
#   bash tools/checks/run-all.sh --only 4,10     chosen checks by number
#   bash tools/checks/run-all.sh --list          list the checks
#
# Exit status: 0 when nothing FAILed (WARNs allowed), 1 when any check FAILed.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
checks=("$here"/checks/[0-9][0-9]-*.sh)

only=""
case "${1:-}" in
  --fast)   only="1,2,3,4,8,10,11,12" ;;
  --staged) only="2,4,10"; export CHECKS_STAGED=1 ;;
  --only)   only="${2:?--only needs check numbers, e.g. --only 4,10}" ;;
  --list)   for c in "${checks[@]}"; do b="$(basename "$c" .sh)"; printf '%s  %s\n' "${b%%-*}" "${b#*-}"; done; exit 0 ;;
  "") ;;
  -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown option: $1 (try --help)" >&2; exit 64 ;;
esac

selected() { # check number without leading zero
  [ -z "$only" ] && return 0
  case ",$only," in *",$1,"*|*",0$1,"*) return 0 ;; esac
  return 1
}

np=0; nw=0; nf=0; summary=()
for c in "${checks[@]}"; do
  b="$(basename "$c" .sh)"; num="${b%%-*}"; n=$((10#$num))
  selected "$n" || continue
  start=$(date +%s)
  CHECK_NAME="$b" bash "$c"
  rc=$?
  secs=$(( $(date +%s) - start ))
  case "$rc" in
    0) np=$((np + 1)); summary+=("PASS  $b (${secs}s)") ;;
    2) nw=$((nw + 1)); summary+=("WARN  $b (${secs}s)") ;;
    1) nf=$((nf + 1)); summary+=("FAIL  $b (${secs}s)") ;;
    *) nf=$((nf + 1)); summary+=("FAIL  $b (${secs}s, crashed with exit $rc)") ;;
  esac
  echo
done

echo "==== Summary"
printf '%s\n' "${summary[@]}"
echo "==== $np PASS, $nw WARN, $nf FAIL"
[ "$nf" -eq 0 ]
