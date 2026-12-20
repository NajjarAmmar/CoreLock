#!/usr/bin/env bash
# Test: an entry in secrets-allowlist.txt accepts one finding in one commit, and nothing more.
#
#   bash tools/checks/tests/test-secrets-allowlist.sh
#
# Builds a throwaway repository in a temp folder (never in this repository), commits a fake key
# in .claude/settings.local.json, accepts that commit, then commits the same file again with a
# new fake key. The keys are generated at run time, so no key-shaped text is stored in git.
# Exit 0 when every case behaves, 1 otherwise.
set -u
helpers="$(cd "$(dirname "$0")/.." && pwd)/lib/helpers.js"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fails=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fails=$((fails + 1)); }
fake_key() { node -e 'process.stdout.write("sk-or-v1-" + require("crypto").randomBytes(32).toString("hex"))'; }

r="$work/repo"; mkdir -p "$r/.claude" "$r/tools/checks"
g() { git -C "$r" -c core.excludesFile= -c user.name=test -c user.email=test@invalid -c core.autocrlf=false -c commit.gpgsign=false "$@"; }
g init -q
echo "readme" >"$r/README.md"; g add README.md; g commit -qm base

printf '{"env":{"KEY":"%s"}}\n' "$(fake_key)" >"$r/.claude/settings.local.json"
g add -f .claude/settings.local.json; g commit -qm "leak 1"; first="$(g rev-parse HEAD)"
has() { [ -n "$(g ls-tree "$1" -- .claude/settings.local.json)" ]; } # the fixture really holds the file
has "$first" || { echo "FAIL  fixture: leak 1 was not committed"; exit 1; }
g rm -q .claude/settings.local.json; g commit -qm "remove 1"
allow="$r/tools/checks/secrets-allowlist.txt"
cat >"$allow" <<EOF
# test entries
$first .claude/settings.local.json openrouter-api-key revoked (test)
$first .claude/settings.local.json sensitive-file-name tracked by mistake (test)
EOF

# 1. The accepted commit is no longer reported.
out="$(node "$helpers" secrets-history "$r" "$allow")"; rc=$?
if [ "$rc" -eq 0 ] && [ -z "$out" ]; then ok "accepted finding in ${first:0:12} is not reported"
else bad "accepted finding still reported (exit $rc): $out"; fi

# 2. A new commit of the same file, with a new key, is still caught.
mkdir -p "$r/.claude"
printf '{"env":{"KEY":"%s"}}\n' "$(fake_key)" >"$r/.claude/settings.local.json"
g add -f .claude/settings.local.json; g commit -qm "leak 2"; second="$(g rev-parse HEAD)"
has "$second" && [ "$second" != "$first" ] || { echo "FAIL  fixture: leak 2 was not committed"; exit 1; }
out="$(node "$helpers" secrets-history "$r" "$allow")"; rc=$?
if [ "$rc" -eq 10 ] && grep -q "^${second:0:12}	.claude/settings.local.json	openrouter-api-key$" <<<"$out" \
   && grep -q "^${second:0:12}	.claude/settings.local.json	sensitive-file-name$" <<<"$out" \
   && ! grep -q "^${first:0:12}" <<<"$out"; then ok "new commit ${second:0:12} of the same file is caught (key and file name)"
else bad "new commit of the same file not caught as expected (exit $rc): $out"; fi

# 3. The same file in the current tree is caught: the allow-list never applies to current files.
out="$(node "$helpers" secrets-files "$r" 0)"; rc=$?
if [ "$rc" -eq 10 ] && grep -q "openrouter-api-key" <<<"$out"; then ok "the file in the current tree is caught"
else bad "the file in the current tree was not caught (exit $rc): $out"; fi

# 4. An entry for another path or another rule accepts nothing.
printf '%s .claude/other.json openrouter-api-key wrong path (test)\n%s .claude/settings.local.json jwt wrong rule (test)\n' \
  "$second" "$second" >"$allow.other"
out="$(node "$helpers" secrets-history "$r" "$allow.other")"; rc=$?
if [ "$rc" -eq 10 ] && grep -q "^${second:0:12}	.claude/settings.local.json	openrouter-api-key$" <<<"$out"; then
  ok "an entry with another path or rule accepts nothing"
else bad "an entry with another path or rule changed the result (exit $rc): $out"; fi

# 5. A malformed line (old format, short commit, no reason) stops the check instead of matching.
for line in "openrouter-api-key .claude/settings\.local\.json old format" \
            "${first:0:7} .claude/settings.local.json openrouter-api-key short commit" \
            "$first .claude/settings.local.json openrouter-api-key"; do
  printf '%s\n' "$line" >"$allow.bad"
  node "$helpers" secrets-history "$r" "$allow.bad" >/dev/null 2>&1; rc=$?
  if [ "$rc" -eq 3 ]; then ok "malformed entry stops the check: ${line:0:40}..."
  else bad "malformed entry did not stop the check (exit $rc): ${line:0:40}..."; fi
done

echo "==== $([ "$fails" -eq 0 ] && echo "all cases pass" || echo "$fails case(s) failed")"
[ "$fails" -eq 0 ]
