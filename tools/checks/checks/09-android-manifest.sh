#!/usr/bin/env bash
# 9. Android release manifest: allowBackup="false", no cleartext traffic, not debuggable, and
# no exported component without a permission (except the launcher activity and receivers for
# protected system broadcasts, which are listed for a human to check the code).
#
# Uses the merged manifest of the release build when it exists and is newer than every source
# manifest and build file; otherwise the source manifests, with a WARN (library components
# and Gradle-injected attributes are then not seen). Build one with
#   ./gradlew :app:processEnterpriseReleaseManifest
. "$(dirname "$0")/../lib/common.sh"
need_node

app="$CHECK_ROOT/app"
merged="$(ls -t "$app"/build/intermediates/merged_manifests/*[Rr]elease*/*/AndroidManifest.xml 2>/dev/null | grep -i enterprise | head -n 1)"
[ -n "$merged" ] || merged="$(ls -t "$app"/build/intermediates/merged_manifests/*[Rr]elease*/*/AndroidManifest.xml 2>/dev/null | head -n 1)"

# Current = newer than every source manifest, and the same versionCode as the build file.
# (Gradle leaves the file untouched when its inputs did not change, so the build file's date
# alone says nothing.)
fresh=0
if [ -n "$merged" ]; then
  fresh=1
  for src in "$app"/src/*/AndroidManifest.xml; do
    [ -f "$src" ] && [ "$src" -nt "$merged" ] && { fresh=0; break; }
  done
  want="$(grep -oE 'versionCode\s*=\s*[0-9]+' "$app/build.gradle.kts" 2>/dev/null | grep -oE '[0-9]+$' | head -n 1)"
  got="$(grep -oE 'android:versionCode="[0-9]+"' "$merged" | grep -oE '[0-9]+' | head -n 1)"
  [ -n "$want" ] && [ "$want" = "$got" ] || fresh=0
fi

if [ "$fresh" = 1 ]; then
  files=("$merged")
  pass "using the merged release manifest (${merged#"$CHECK_ROOT"/})"
else
  if [ -n "$merged" ]; then warn "the merged release manifest is older than the sources: checking source manifests instead"
  else warn "no merged release manifest: checking source manifests (library components not seen)"; fi
  info "for the full check: ./gradlew :app:processEnterpriseReleaseManifest"
  files=("$app/src/main/AndroidManifest.xml")
  for d in "$app"/src/*/; do
    case "$(basename "$d")" in main|debug|test|androidTest*|testFixtures) continue ;; esac
    [ -f "$d/AndroidManifest.xml" ] && files+=("$d/AndroidManifest.xml")
  done
  # Without the merged manifest, a debuggable release can only be seen in the build file.
  if awk '/release *\{/,/^ *\}/' "$app/build.gradle.kts" 2>/dev/null | grep -qE 'isDebuggable\s*=\s*true'; then
    fail "app/build.gradle.kts: the release build type sets isDebuggable = true"
  fi
fi
[ -f "${files[0]}" ] || { fail "no manifest found at ${files[0]#"$CHECK_ROOT"/}"; finish; }

helper_to "$CHECK_TMP/manifest.txt" manifest "${files[@]}"
out="$(cat "$CHECK_TMP/manifest.txt")"
fails="$(printf '%s\n' "$out" | awk -F'\t' '$1=="FAIL"')"
if [ -n "$fails" ]; then
  fail "manifest problem(s):"
  printf '%s\n' "$fails" | while IFS=$'\t' read -r _ f msg; do info "${f#"$CHECK_ROOT"/}: $msg"; done
  info "fix: allowBackup=\"false\"; no debuggable or cleartext in release; exported=\"false\" or a"
  info "signature/system permission on the component (CLAUDE.md §4.2 Platform)"
else
  pass "allowBackup=false, not debuggable, no cleartext attribute, every exported component protected"
fi
printf '%s\n' "$out" | awk -F'\t' '$1=="NOTE"' | while IFS=$'\t' read -r _ f msg; do info "$msg"; done

nsc="$app/src/main/res/xml/network_security_config.xml"
if [ -f "$nsc" ]; then
  helper_to "$CHECK_TMP/nsc.txt" cleartext "$nsc"
  if [ ! -s "$CHECK_TMP/nsc.txt" ]; then pass "network_security_config.xml permits no cleartext"
  else fail "network_security_config.xml sets cleartextTrafficPermitted=\"true\""; fi
else
  warn "no network_security_config.xml: Android 7.0 to 8.1 would allow cleartext by default"
fi
finish
