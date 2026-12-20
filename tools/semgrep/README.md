# Semgrep rules for CoreLock

`corelock-rules.yml` turns most of the red-flag scan in [CLAUDE.md](../../CLAUDE.md) §4.3 into
16 Semgrep rules for the Kotlin code. It is a developer tool: it is not part of the app
and not part of the build, and CI does not run it (yet).

## Run

From the repository root, with the Semgrep CLI installed:

```
semgrep scan --config tools/semgrep/corelock-rules.yml --metrics=off app/src/main app/src/enterprise
```

Without a local install, the official image works the same way. Mount the repository
read-only and run with no network:

```
docker run --rm --network none -e SEMGREP_SEND_METRICS=off -v "$PWD:/src:ro" -w /src \
  semgrep/semgrep semgrep scan --config tools/semgrep/corelock-rules.yml --metrics=off app/src/main app/src/enterprise
```

`--metrics=off` (and `SEMGREP_SEND_METRICS=off`) keeps Semgrep from sending usage data;
CoreLock promises no telemetry, and that includes its tools.

## What the rules check

| Rule | Flags |
|---|---|
| `log-exception-in-release` | `Log.w`/`Log.e` with an exception, or its message. Both stay in release builds (only v/d/i are stripped); log the exception's class instead. |
| `empty-catch` | A catch block with nothing in it, not even a comment. |
| `pendingintent-mutable` | `PendingIntent.FLAG_MUTABLE`. |
| `receiver-registered-without-export-flag` | `registerReceiver` with two arguments (exported below Android 13). |
| `weak-hash` | MD5 or SHA-1 through `MessageDigest`. |
| `ecb-or-static-cipher` | AES/DES in ECB mode, or with no mode given. |
| `trust-all-certificates` | A `checkServerTrusted`/`checkClientTrusted` with an empty body. |
| `hostname-verifier-allows-all` | A `HostnameVerifier` lambda that returns `true`. |
| `tls-socket-without-name-check` | A cast to `SSLSocket` (a raw socket checks the chain, not the host name). |
| `cleartext-url` | A `"http://…"` string literal. |
| `sql-built-from-strings` | `execSQL`/`rawQuery`/`SimpleSQLiteQuery` built with templates or `+`. |
| `webview` | WebView, JavaScript enabled, or a JavaScript interface. |
| `world-accessible-file` | `MODE_WORLD_READABLE`/`MODE_WORLD_WRITEABLE`. |
| `process-execution` | `Runtime.exec` or `ProcessBuilder`. |
| `insecure-random-for-secrets` | `java.util.Random` or `kotlin.random.Random`. |
| `hardcoded-secret` | A long literal assigned to something named key, secret, password or token. |

## Known false positives and accepted hits

Every hit needs a look; these are known and accepted (checked with Semgrep 1.189.0). "Hits" is how
many results the row accepts: `tools/checks/checks/05-semgrep.sh` fails on any hit over it.

| Where | Rule | Hits | Why it is accepted |
|---|---|---|---|
| `core/tls/ClientHelloParser.kt` (`ja3Hash`) | `weak-hash` | 1 | JA3 is defined as an MD5 of the fingerprint string; it identifies, it protects nothing. |
| `core/tls/QuicInitial.kt` (header protection) | `ecb-or-static-cipher` | 1 | QUIC header protection is AES-ECB on one block by specification (RFC 9001 §5.4.3). |
| `vpn/forwarder/DnsHandler.kt` (DoH socket) | `tls-socket-without-name-check` | 1 | `endpointIdentificationAlgorithm = "HTTPS"` is set right after the cast; the rule can't see it. |
| `vpn/mitm/MitmEngine.kt` (upstream socket) | `tls-socket-without-name-check` | 1 | Same: the host name check is set right after the cast. |
| `vpn/mitm/MitmEngine.kt` (`accept()`) | `tls-socket-without-name-check` | 1 | Server side of the inspection proxy: there is no host name to check. |
| `vpn/mitm/MitmEngine.kt` (server context) | `trust-all-certificates` | 2 | The context that faces the device as a server (`checkClientTrusted` and `checkServerTrusted`, one hit each); it requests no client certificate and never checks a real server. The upstream side uses the platform trust store with host name checks. |
| `data/repository/LocalDataEraser.kt` | `sql-built-from-strings` | 1 | The table names come from a constant list in the same file. |
| `app/adprivacy/AdPrivacyLinks.kt` | `empty-catch` | 1 | The loop tries the next settings screen; a total failure is returned as `false` and shown. |

## Not covered

The rules read Kotlin only. Manifest and resource items of §4.3 (`exported="true"`,
`cleartextTrafficPermitted`) are left to lint, `ReceiverExportTest`, `NetworkSecurityConfigTest`
and `tools/checks/checks/09-android-manifest.sh`, not checked here. `Log.w`/`Log.e` lines that
write a domain, an address or a package name in their own text are not caught by these rules;
`tools/checks/checks/10-logging.sh` catches the usual variable names, and the rest still needs a
look by hand.

These rules run as check 5 of `tools/checks/run-all.sh` (see [tools/checks/README.md](../checks/README.md)).
