#!/usr/bin/env bash
# 7. Gradle dependency verification (CLAUDE.md §10): it is on, nothing loosens it, and the
# build's dependencies resolve with it in strict mode.
. "$(dirname "$0")/../lib/common.sh"

meta="$CHECK_ROOT/gradle/verification-metadata.xml"
if [ ! -f "$meta" ]; then fail "gradle/verification-metadata.xml is missing: dependency verification is off"; finish; fi

if grep -q '<verify-metadata>true</verify-metadata>' "$meta"; then
  pass "verification-metadata.xml: checksums are verified ($(grep -c '<component ' "$meta") components listed)"
else
  fail "verification-metadata.xml does not set <verify-metadata>true</verify-metadata>"
fi
if grep -q '<verify-signatures>true</verify-signatures>' "$meta"; then
  info "PGP signatures are verified too"
else
  info "PGP signatures are not verified by Gradle (checked by hand when adding an entry, CLAUDE.md §10)"
fi

# Anything that turns verification down: project properties, the user's own Gradle home
# (it applies to every build on this machine), and the workflows.
loose='dependency\.verification\s*=\s*(lenient|off)|--dependency-verification[= ](lenient|off)'
hits="$(grep -nEH "$loose" "$CHECK_ROOT/gradle.properties" "$CHECK_ROOT"/.github/workflows/*.y*ml "$CHECK_ROOT/gradlew" 2>/dev/null || true)"
if [ -n "$hits" ]; then
  fail "dependency verification is loosened:"; printf '%s\n' "$hits" | while read -r l; do info "${l#"$CHECK_ROOT"/}"; done
else
  pass "nothing in the repository sets verification to lenient or off"
fi
userprops="${GRADLE_USER_HOME:-$HOME/.gradle}/gradle.properties"
if [ -f "$userprops" ] && grep -qE "$loose" "$userprops"; then
  warn "your own $userprops loosens verification for every build on this machine"
fi

if [ ! -f "$CHECK_ROOT/gradlew" ]; then not_run "no gradlew: resolution not tested"; finish; fi
log="$CHECK_TMP/gradle.log"
# Configuring the build loads (and verifies) the plugin jars. The release libraries are only
# verified when their files are fetched: resolving the graph alone (as :app:osvLockfile does)
# checks .pom/.module files and passed with a corrupted jar checksum in testing. The init
# script's task fetches the release runtime jars and aars.
init="$CHECKS_LIB/resolve-release-artifacts.init.gradle.kts"
if (cd "$CHECK_ROOT" && bash ./gradlew --no-daemon -q --dependency-verification strict \
      --init-script "$init" :app:resolveReleaseArtifactsForChecks) >"$log" 2>&1; then
  pass "plugins and the release libraries' files ($(grep -oE '[0-9]+ files' "$log" | head -n 1)) pass strict verification"
else
  fail "resolution failed under strict verification:"
  grep -iE 'verification|checksum|signature|failed' "$log" | head -n 12 | while read -r l; do info "$l"; done
  info "fix: see CLAUDE.md §10. Add only the entries Gradle reports, check each against Maven"
  info "Central, and never regenerate the file wholesale"
fi
finish
