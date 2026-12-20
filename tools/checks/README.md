# CoreLock security checks

Twelve checks for the repository itself (not the app at run time): secrets in the files and the
whole history, ignore rules, merge leftovers, the Semgrep rules, known-vulnerable libraries,
Gradle dependency verification, workflow pinning and permissions, the release manifest, release
logging, documentation links and the AI agent settings. One command runs them all.

They are developer tools. They are not part of the app or its build, add no dependency to the
app, and send no data anywhere (see [Network](#network)).

## Run

From the repository root, in Git Bash on Windows or a shell on Linux:

```
bash tools/checks/run-all.sh                 # all 12 (about a minute; measured 61 s on Windows)
bash tools/checks/run-all.sh --fast          # 1 2 3 4 8 10 11 12, about 15 seconds
bash tools/checks/run-all.sh --only 2,4      # chosen checks by number
bash tools/checks/run-all.sh --staged        # what the pre-commit hook runs
bash tools/checks/run-all.sh --list          # numbers and names
bash tools/checks/checks/04-conflict-markers.sh   # one check on its own
```

Needs: Git, Bash, `curl`, `node` (any current version; the parsing is plain Node with no
packages), Docker for check 5, and the Android SDK set up for checks 6 and 7 (they run Gradle).
A check whose tool is missing reports **WARN: NOT RUN**, never PASS. With `CHECKS_STRICT=1` (CI)
it is a FAIL instead.

| Variable | Meaning |
|---|---|
| `CHECK_ROOT` | Repository to check (default: the one you are in). The fixture tests use it. |
| `CHECKS_STRICT=1` | A check that cannot run fails. |
| `CHECKS_CACHE` | Where the pinned tools are kept (default `~/.cache/corelock-checks`). |

## Read the output

Each check prints one or more lines:

```
PASS  [04-conflict-markers] no conflict markers in tracked files
WARN  [01-git-state] 2 tracked file(s) changed but not committed (git status)
FAIL  [02-secrets] own patterns, full history (all refs): 1 finding(s) (...)
      [02-secrets]   6b0f807db14c  .claude/settings.local.json  openrouter-api-key
```

- **PASS**: checked, nothing wrong.
- **WARN**: something to look at that does not block, or a check that could not run.
- **FAIL**: must be fixed (or, for a proven false positive, accepted by the owner).
- Indented lines are details: where, and what to do.

`run-all.sh` ends with a summary and exits 1 if any check failed, 0 otherwise.

**Secrets are never printed.** The secret check names the commit, file, line and kind of key,
never the value. gitleaks runs with `--redact`, and its report is read only for those fields.

## The checks

| # | Check | Fails when | Tools |
|---|---|---|---|
| 1 | `git-state` | An untracked, not ignored file looks sensitive (key store, `.env`, credentials). Warns on uncommitted changes, being behind the upstream (as of the last fetch), no upstream, or a detached HEAD. | git |
| 2 | `secrets` | A key, token, private key block, signing password, credentials in a URL, or a sensitive file (`.jks`, `.keystore`, `.p12`, `.env`, `google-services.json`, `release-signing*.properties`, `.claude/settings.local.json`) is in the current files **or anywhere in the history of every branch, tag, remote branch and the stash**. | gitleaks 8.24.3 (the version CI uses), own patterns in `lib/helpers.js` |
| 3 | `ignore-rules` | `.gitignore` does not ignore one of 21 sensitive sample paths (at the root and in `app/`), or such a file is tracked. | git check-ignore |
| 4 | `conflict-markers` | A tracked text file has a line starting with seven `<`, `=`, `>` or `\|` (the markers a merge or `git stash pop` leaves). This is what commit 91a45fa shipped in CLAUDE.md. | git grep |
| 5 | `semgrep` | A hit of `tools/semgrep/corelock-rules.yml` is not in the accepted table of [tools/semgrep/README.md](../semgrep/README.md), or a row there gets more hits than it accepts. Warns when a row gets fewer (fixed code; update the table). | Semgrep 1.189.0 in Docker (image pinned by digest), no network, metrics off |
| 6 | `dependencies` | A library in the release build has a known vulnerability. | `:app:osvLockfile`, osv-scanner 2.6.0 (the version CI uses) with its offline database |
| 7 | `gradle-verification` | `gradle/verification-metadata.xml` is missing or does not verify checksums, something sets verification to lenient or off, or the plugins and release libraries' files fail strict verification. | Gradle with an init script (`lib/resolve-release-artifacts.init.gradle.kts`) |
| 8 | `workflows` | An action is not pinned to a full commit SHA (or a Docker action to a digest), a workflow has no `permissions` block or a non-read one, a job writes without being on the approved list, a checkout keeps its credentials without approval, or `pull_request_target` is used. | `lib/helpers.js`; approved exceptions in `workflow-allowlist.txt` (CLAUDE.md §11) |
| 9 | `android-manifest` | The release manifest allows backup, is debuggable, allows cleartext (attribute or `network_security_config.xml`), or exports a component without a permission. The launcher activity and receivers for protected system broadcasts only (like `BOOT_COMPLETED`) are allowed and listed, so someone checks that the code tests the action. Uses the merged release manifest when it is current (newer than the source manifests, same `versionCode`); otherwise the source manifests, with a WARN. | `lib/helpers.js` |
| 10 | `logging` | A `Log.w`, `Log.e` or `Log.wtf` (they stay in release builds) writes an exception, its message, or a variable named like a host, domain, IP, address, URL or package. One line at a time: a call over several lines is caught by check 5. | git grep |
| 11 | `docs-links` | A relative link or `#anchor` in `README.md`, `CLAUDE.md` or `docs/` points nowhere. Web links are not fetched. | `lib/helpers.js` |
| 12 | `agent-settings` | `.claude/settings.json` is not valid JSON, has no deny rules, or has anything else (allow rules, hooks, environment, MCP servers); or `.claude/settings.local.json` is tracked or not ignored. | `lib/helpers.js` |

## What to do on FAIL

- **Secret (check 2).** A secret that was ever pushed is leaked, even if a later commit removed
  it: every clone and fork has the history. First revoke or rotate it with whoever issued it.
  Then remove it from the current files. Rewriting history (for example with `git filter-repo`)
  only helps after that, needs a force-push and every clone to re-clone, and is the owner's
  decision (CLAUDE.md §1.1). A finding that is proven not to be a secret (test data), or a secret
  that is already revoked, is accepted for that one commit only, with the owner's review:
  - gitleaks: its fingerprint `commit:path:rule:line` in `/.gitleaksignore` (CI reads it too);
  - own patterns: a line `<commit> <path> <rule> <reason>` in `secrets-allowlist.txt`.

  Neither covers a later commit or the current files, so committing the same file again is
  still caught. Record a real leak in [docs/security/INCIDENTS.md](../../docs/security/INCIDENTS.md).
- **Semgrep (check 5).** Fix the code. Only a proven false positive goes in the accepted table,
  with the reason and the number of hits.
- **Vulnerable library (check 6).** Upgrading is a dependency change: ask the owner first
  (CLAUDE.md §1.4). An accepted risk goes in an `osv-scanner.toml` next to the lockfile, with a
  reason and an end date.
- **Verification (check 7).** Follow CLAUDE.md §10: add only the entries Gradle reports, check
  each against Maven Central, never regenerate the file wholesale.
- **Workflow (check 8).** Pin with the full SHA and a `# vX.Y.Z` comment. A write permission or
  kept credentials need the owner's approval, then a line in `workflow-allowlist.txt` and in
  CLAUDE.md §11.
- **Everything else**: the detail lines say what to change.

## Pre-commit hook

`hooks/pre-commit` runs checks 2, 4 and 10 on the staged files only, in a few seconds. It is not
active until you enable it for your clone:

```
git config core.hooksPath tools/checks/hooks
```

To skip it once, knowingly: `git commit --no-verify` (CI still runs the checks). If you commit
with a Git GUI, make one test commit after enabling the hook to see that it runs there too.

## Network

- **gitleaks and osv-scanner** are downloaded once from their GitHub releases into
  `CHECKS_CACHE` and refused unless their SHA-256 matches the value pinned in the check script.
- **Semgrep** is pulled once as a Docker image pinned by digest; the scan runs with
  `--network none` and `--metrics=off`.
- **osv-scanner** downloads the public OSV database for Maven (into its own cache,
  `osv-scalibr`) and compares offline; the list of our libraries is not sent anywhere. (CI's job
  queries the OSV API instead.)
- **Gradle** (checks 6 and 7) downloads dependencies the build needs, as any build does.
- Nothing else. Web links in the docs are not fetched.

## Tests

The checks were tested against fixture repositories outside the repository: a clean copy
passes every check, and each check fails on a planted problem (a fake key committed and
deleted again, conflict markers, an unpinned action, `Log.e(TAG, msg, e)`, a corrupted
checksum in `verification-metadata.xml`, and more). Never plant anything in this repository to
test a check.

`tests/test-secrets-allowlist.sh` tests the allow-list (CI runs it next to the checks): it builds a throwaway
repository in a temp folder with generated fake keys and shows that an entry accepts its one
commit only, that a new commit of the same file and the file in the current tree are still
caught, and that a malformed line stops the check:

```bash
bash tools/checks/tests/test-secrets-allowlist.sh
```

## Files

| File | What it is |
|---|---|
| `run-all.sh` | Entry point. |
| `checks/NN-*.sh` | One check each; can run on its own. |
| `lib/common.sh` | Shared shell helpers: results, pinned downloads, temporary folder. |
| `lib/helpers.js` | Parsing in plain Node: secret patterns, Markdown links, manifests, workflows, JSON. |
| `lib/resolve-release-artifacts.init.gradle.kts` | Gradle init script for check 7 (not part of the app build). |
| `secrets-allowlist.txt` | Accepted own-pattern findings, one commit each (format in the file). |
| `tests/test-secrets-allowlist.sh` | Test that an allow-list entry accepts one commit only. |
| `workflow-allowlist.txt` | Write permissions and kept credentials the owner approved. |
| `hooks/pre-commit` | The optional pre-commit hook. |
