#!/usr/bin/env bash
# 3. Ignore rules: .gitignore must ignore every sensitive file name the secret check knows,
# anywhere in the tree, and none of them may be tracked. Checked with git check-ignore on
# sample paths (nothing is created).
. "$(dirname "$0")/../lib/common.sh"

samples=(
  release.jks app/release.jks upload.keystore app/debug.keystore cert.p12 cert.pfx
  platform.pk8 output.pepk
  .env app/.env
  google-services.json app/google-services.json
  release-signing.properties release-signing.local.properties app/release-signing.properties
  keystore.properties key.properties signing.properties local.properties app/local.properties
  .claude/settings.local.json
)

missing=()
for p in "${samples[@]}"; do
  git -C "$CHECK_ROOT" check-ignore -q --no-index -- "$p" || missing+=("$p")
done
if [ "${#missing[@]}" -eq 0 ]; then
  pass "all ${#samples[@]} sensitive sample paths are ignored"
else
  fail "${#missing[@]} sensitive path(s) are NOT ignored by .gitignore:"
  for p in "${missing[@]}"; do info "$p"; done
  info "fix: add a pattern for each to .gitignore (anywhere in the tree, not only the root)"
fi

tracked="$(git -C "$CHECK_ROOT" ls-files | grep -Ei '(\.(jks|keystore|p12|pfx|pk8|pepk)$|(^|/)\.env$|google-services\.json$|release-signing[^/]*\.properties$|(^|/)(keystore|key|signing|local)\.properties$|(^|/)\.claude/settings\.local\.json$)' | grep -vi template || true)"
if [ -n "$tracked" ]; then
  fail "sensitive file(s) are tracked even though they should be ignored:"
  printf '%s\n' "$tracked" | while read -r f; do info "$f"; done
  info "fix: git rm --cached <file> (keeps your copy), then check the secret check's history result"
else
  pass "no sensitive file is tracked (templates excepted)"
fi
finish
