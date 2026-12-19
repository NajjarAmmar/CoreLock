# Architecture Decision Records

One file per significant decision: why it was made, what else was considered, and
what it costs. A record is never rewritten when the decision changes; a new record
replaces it and the old one is marked **Superseded by NNNN**.

| # | Decision | Status |
|---|---|---|
| [0001](0001-github-releases-not-google-play.md) | Distribute on GitHub Releases, not Google Play | Accepted |
| [0002](0002-four-blocking-layers.md) | Block in four layers with one name decision | Accepted |
| [0003](0003-blocklist-selection.md) | HaGeZi and OISD small as the blocklists | Accepted |
| [0004](0004-quic-gate-limits.md) | Hold QUIC until the ClientHello is readable, with hard limits | Accepted |
| [0005](0005-remove-flutter-rust-ios.md) | Remove Flutter, Rust, iOS and the IPv6 proxy | Accepted |
| [0006](0006-single-enterprise-flavor.md) | Ship one app: the enterprise flavor | Accepted |
| [0007](0007-adblock-domain-rule-parser.md) | Read the domain-level subset of adblock rule syntax | Proposed |
| [0008](0008-adguard-dns-filter-optional.md) | AdGuard DNS filter as an optional blocklist | Proposed |
| [0009](0009-browser-content-filtering.md) | Content filtering in browsers through HTTPS inspection | Proposed |
| [0010](0010-block-reason-and-one-tap-allow.md) | Show why a name was blocked, and allow it in one tap | Proposed |
| [0011](0011-blocklist-update-safety.md) | Guard against bad list updates and show when lists last updated | Proposed |
| [0012](0012-doh-upstream-off-by-default.md) | Keep encrypted upstream DNS (DoH) off by default | Accepted |
| [0013](0013-export-import-rules-and-settings.md) | Export and import of rules and settings (D2) | Accepted (2026-11-04) |
| [0014](0014-compact-blocklist-storage.md) | Keep blocklists in memory as sorted 64-bit fingerprints | Accepted (2026-11-22, shipped in 1.2.0) |
| [0015](0015-ech-stripping-at-strict.md) | Optionally remove ECH keys from DNS answers at Strict | Accepted (2026-11-05, off by default) |
| [0016](0016-upstream-dns-fallback.md) | Fall back when the upstream DNS server doesn't answer | Proposed (for 1.3) |
| [0017](0017-user-block-rules-cover-subdomains.md) | User Block rules cover subdomains; Allow rules stay exact | Accepted (2026-11-16, 1.2.1) |
| [0018](0018-rename-code-only-names.md) | Rename the code-only "PrivacyGuard" names in a future major version | Proposed (not before 2.0) |

Where a record says *not recorded*, the reason was not written down at the time.
The owner fills it in; nobody guesses it.

## Template

Copy this into `NNNN-short-title.md` (next free number, lowercase, hyphens).

```markdown
# NNNN. Title

- **Status:** Proposed | Accepted | Superseded by NNNN
- **Date:** YYYY-MM-DD
- **Commits:** `abc1234`

## Context
What problem forced a decision, and the facts that shaped it.

## Decision
What we do, in one or two short paragraphs.

## Alternatives
Each option considered and why it lost.

## Consequences
What gets better, what gets worse, and what we must keep doing because of it.
```
