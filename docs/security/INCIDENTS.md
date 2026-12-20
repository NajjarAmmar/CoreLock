# Security incidents

Every security incident in this repository: what happened, how it was found, and what was done.
Values of secrets are never written here. Newest first.

---

## 2026-12-20: API key in the public git history

| | |
|---|---|
| **What** | An API key for a third-party AI service (OpenRouter), used only by a development tool on the owner's computer. It was never part of the app: no APK, release or app code contained it, and the app never contacted that service. |
| **Committed** | 2026-04-22, commit `6b0f807`, in `.claude/settings.local.json` (a local settings file of the coding assistant). |
| **Removed from the files** | 2026-04-24, commit `a215c7e`. The file itself stayed tracked, without the key, until 2026-11-07 (commit `216adba`). |
| **Exposure** | The commit is in the history of every branch and of tags `v1.0.0` and `v1.2.0`. The repository is public, so the key was readable by anyone in the history from 2026-04-22 until it was revoked. The released source trees do not hold the key: `v1.0.0` (and its source download) contains the file, but the version without the key; `v1.2.0` does not contain the file. |
| **Found** | 2026-12-20, by `tools/checks` check 2 (secrets in the full history), on its first run. |
| **Revoked** | 2026-12-20, by the owner, at the service. |
| **Misuse** | [OWNER: result of the service's usage log, e.g. "no use the owner does not recognise" or what was seen] |
| **Users affected** | None known. The key gave access to the owner's account at that service only, not to CoreLock, its signing key, or any user data. |

**Root cause.** When the key was committed, `.gitignore` did not exclude
`.claude/settings.local.json`. An ignore rule for it was added the same day (commit `af1aa66`),
but an ignore rule does not untrack a file git already tracks, so the file stayed in git for
six more months. The CI secret scan (gitleaks-action) only scans the commits of each push or
pull request, never the existing history, so it never saw the key.

**Fix.**
- The key was revoked (the only step that removes the risk; the history still holds the dead
  value).
- The file is untracked and ignored (`.gitignore`, `/.claude/*` except the shared
  `settings.json`). Check 3 confirms it is ignored and check 12 that it is not tracked.
- Check 2 of `tools/checks` scans the whole history of every branch and tag with gitleaks and
  CoreLock's own patterns. The `repo-checks` CI job runs it on every push and pull request.
- The finding is accepted for commit `6b0f807` only (`/.gitleaksignore` and
  `tools/checks/secrets-allowlist.txt`, both marked "revoked 2026-12-20"). Committing the same
  file again is still caught (`tools/checks/tests/test-secrets-allowlist.sh`).

**Not done, on purpose.** The history was not rewritten. The key is dead, and rewriting would
need a force-push, new tags and every clone and fork to re-clone (CLAUDE.md §1.1), while copies
already made would keep the old history anyway.
