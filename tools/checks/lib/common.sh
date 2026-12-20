# Shared helpers for tools/checks. Sourced by every check; not run on its own.
#
# A check reports one or more results with pass/warn/fail and ends with `finish`.
# Exit codes: 0 PASS, 2 WARN, 1 FAIL. run-all.sh treats anything else as FAIL.
#
# Environment:
#   CHECK_ROOT      repository to check (default: the git top level of the current folder).
#                   The fixture tests point it at a scratch repository.
#   CHECKS_STRICT   1 = a check that cannot run (no Docker, no Node, unsupported OS) is a
#                   FAIL instead of a WARN. CI sets it, so nothing passes by not running.
#   CHECKS_CACHE    where pinned tools are downloaded (default: ~/.cache/corelock-checks),
#                   always outside the repository.
#   CHECKS_STAGED   1 = check only what is staged for commit (the pre-commit hook sets it).

set -u

CHECKS_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECKS_DIR="$(cd "$CHECKS_LIB/.." && pwd)"
# The toolkit's own repository: rules and accepted lists come from here, never from the
# repository being checked (a fixture, or a branch that edited them).
TOOLKIT_ROOT="$(cd "$CHECKS_DIR/../.." && pwd)"
CHECK_ROOT="${CHECK_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
CHECKS_STRICT="${CHECKS_STRICT:-0}"
CHECKS_STAGED="${CHECKS_STAGED:-0}"
CHECKS_CACHE="${CHECKS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/corelock-checks}"
CHECK_NAME="${CHECK_NAME:-$(basename "${0%.sh}")}"

_worst=0   # 0 pass, 2 warn, 1 fail (fail wins over warn)

_say() { printf '%-4s  [%s] %s\n' "$1" "$CHECK_NAME" "$2"; }
pass() { _say PASS "$1"; }
warn() { _say WARN "$1"; [ "$_worst" -eq 1 ] || _worst=2; }
fail() { _say FAIL "$1"; _worst=1; }
info() { printf '      [%s]   %s\n' "$CHECK_NAME" "$1"; }

# A check that cannot run is never a silent PASS.
not_run() {
  if [ "$CHECKS_STRICT" = 1 ]; then fail "NOT RUN: $1"; else warn "NOT RUN: $1"; fi
}

finish() { exit "$_worst"; }

have() { command -v "$1" >/dev/null 2>&1; }

need_node() {
  if ! have node; then not_run "Node.js is needed for this check and was not found"; finish; fi
}

# helper_to OUTFILE COMMAND ARGS...: run lib/helpers.js in the current shell. Exit 0 means
# nothing found, 10 means findings (in OUTFILE); anything else is a crash, and the check FAILs
# right away: a checker that breaks must never look like a PASS.
helper_to() {
  local out="$1"; shift
  node "$CHECKS_LIB/helpers.js" "$@" >"$out" 2>"$out.err"
  local rc=$?
  case "$rc" in
    0|10) return 0 ;;
    *) fail "internal error: helpers.js $1 exited $rc: $(tr '\n' ' ' <"$out.err" | head -c 300)"; finish ;;
  esac
}

# A scratch folder outside the repository, removed when the check ends.
CHECK_TMP="$(mktemp -d)"
trap 'rm -rf "$CHECK_TMP"' EXIT

# Path of the checked repository as Docker on this OS wants it.
host_path() {
  if have cygpath; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

os_id() {
  case "$(uname -s)" in
    Linux*) echo linux ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) echo unsupported ;;
  esac
}

sha256_of() {
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch_pinned URL SHA256 DEST: download once, refuse anything whose SHA-256 differs.
# The only network access in the toolkit; the hashes are pinned in the check scripts.
fetch_pinned() {
  local url="$1" want="$2" dest="$3"
  mkdir -p "$(dirname "$dest")"
  if [ -f "$dest" ] && [ "$(sha256_of "$dest")" = "$want" ]; then return 0; fi
  rm -f "$dest.part"
  curl -sSfL --proto '=https' --tlsv1.2 -o "$dest.part" "$url" || { rm -f "$dest.part"; return 1; }
  local got; got="$(sha256_of "$dest.part")"
  if [ "$got" != "$want" ]; then
    rm -f "$dest.part"
    echo "SHA-256 mismatch for $url" >&2
    return 2
  fi
  mv "$dest.part" "$dest"
}

# Tracked files (or staged ones in pre-commit mode), NUL-separated, relative to CHECK_ROOT.
list_files() {
  if [ "$CHECKS_STAGED" = 1 ]; then
    git -C "$CHECK_ROOT" diff --cached --name-only --diff-filter=ACMR -z
  else
    git -C "$CHECK_ROOT" ls-files -z
  fi
}
