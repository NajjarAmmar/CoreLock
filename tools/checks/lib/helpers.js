#!/usr/bin/env node
// Parsing helpers for tools/checks (JSON, Markdown links, manifests, workflow YAML, secret
// patterns). Plain Node, no packages: it runs in Git Bash on Windows and on Linux CI alike.
//
// Output is one finding per line, tab-separated, so the shell checks can count and print it.
// Exit status: 0 nothing found, 10 findings, anything else an error (common.sh FAILs on it).
// Secret findings NEVER include the matched value: only where it is and which rule matched.
"use strict";

const fs = require("fs");
const path = require("path");
const { spawn, execFileSync } = require("child_process");
const readline = require("readline");

const [, , cmd, ...args] = process.argv;

function die(msg) {
  process.stderr.write(msg + "\n");
  process.exit(3);
}

// ---------------------------------------------------------------- secrets

// Each rule names the key type. The patterns need the secret's body right after the
// prefix, so this file and the docs that describe them never match themselves.
const SECRET_RULES = [
  ["anthropic-api-key", /sk-ant-[A-Za-z0-9_-]{20,}/],
  ["openrouter-api-key", /\bsk-or-v1-[0-9a-f]{64}/],
  ["openai-api-key", /\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/],
  ["google-api-key", /AIza[0-9A-Za-z_-]{35}/],
  ["github-token", /\bgh[pousr]_[A-Za-z0-9]{36,}/],
  ["github-fine-grained-token", /\bgithub_pat_[A-Za-z0-9_]{50,}/],
  ["aws-access-key-id", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["private-key-block", /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/],
];

// A value that only stands in for a secret.
const PLACEHOLDER = /^(?:x+|\*+|\.{3}|<[^>]*>|\$\{?.*|%[A-Z_]+%|changeme|change_me|change-me|your[_-]?.*|example.*|placeholder|redacted|dummy|none|null|empty|password|secret|token|value)$/i;

// Signing passwords with a literal value: properties/YAML lines (NAME=value, NAME: value)
// and quoted literals in code (storePassword = "value"). In code files only a quoted literal
// counts: storePassword = requireNotNull(x) or = someVariable reads the value from elsewhere.
const PASSWORD_LINE = /^\s*["']?[A-Za-z0-9_.-]*(?:store|key)[_.-]?pass(?:word)?["']?\s*[=:]\s*["']?([^"'\s#()\[\]{},;]+)["']?\s*$/i;
const CODE_FILE = /\.(?:kt|kts|java|gradle|groovy|js|mjs|ts|sh|py)$/i;
const PASSWORD_LITERAL = /\b(?:store|key)[_.]?pass(?:word)?\s*[=:(]\s*"([^"$]+)"/i;

// Credentials or tokens inside a URL.
const URL_USERINFO = /\bhttps?:\/\/[^\s\/:@"'<>]+:([^\s\/@"'<>]{3,})@[^\s\/"'<>]+/i;
const URL_TOKEN = /[?&](?:access_token|token|api_key|apikey|key|secret|password|auth|sig)=([A-Za-z0-9_\-.%~]{16,})/i;

function secretRulesFor(line, file = "") {
  const hits = [];
  for (const [name, re] of SECRET_RULES) if (re.test(line)) hits.push(name);
  let m;
  if (!CODE_FILE.test(file) && (m = PASSWORD_LINE.exec(line)) && !PLACEHOLDER.test(m[1])) hits.push("signing-password-value");
  else if ((m = PASSWORD_LITERAL.exec(line)) && !PLACEHOLDER.test(m[1])) hits.push("signing-password-value");
  if ((m = URL_USERINFO.exec(line)) && !PLACEHOLDER.test(m[1])) hits.push("credentials-in-url");
  if ((m = URL_TOKEN.exec(line)) && !PLACEHOLDER.test(m[1])) hits.push("token-in-url");
  return hits;
}

// File names that must never be committed, whatever they contain.
const SENSITIVE_NAME = /(?:\.(?:jks|keystore|p12|pfx|pk8|pepk)$|(?:^|\/)\.env$|(?:^|\/)google-services\.json$|(?:^|\/)release-signing[^/]*\.properties$|(?:^|\/)(?:keystore|key|signing)\.properties$|(?:^|\/)\.claude\/settings\.local\.json$)/i;
// Templates hold placeholders by design; their content is still scanned line by line.
const TEMPLATE_NAME = /template/i;

// Allow-list of accepted history findings, one per line:
//   <commit> <path> <rule> <reason...>
// An entry covers one finding in one commit: the commit (12 or more hex digits of its id), the
// exact path and the exact rule. A later commit of the same file, or the same file in the
// current tree, is still reported. A malformed line stops the check (exit 3), so a typo can
// never widen what is accepted.
function loadAllow(file) {
  if (!file || !fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split(/\r?\n/)
    .map((l, i) => [l.trim(), i + 1])
    .filter(([l]) => l && !l.startsWith("#"))
    .map(([l, n]) => {
      const [commit, entryPath, rule, ...reason] = l.split(/\s+/);
      if (!/^[0-9a-f]{12,40}$/.test(commit || "") || !entryPath || !rule || !reason.length) {
        die(`${path.basename(file)}: line ${n} must be "<commit> <path> <rule> <reason>"`);
      }
      return { commit, file: entryPath, rule };
    });
}
// commit is the full id of the commit that added the finding; null for the current files.
const allowed = (allow, rule, file, commit) =>
  !!commit && allow.some((a) => commit.startsWith(a.commit) && a.file === file && a.rule === rule);

// secrets-files <root> <staged 0|1>: scan current content of tracked files
// (or the staged version of staged files). Prints: file \t line \t rule
function secretsFiles(root, staged) {
  // No allow-list here: an accepted finding is tied to the commit that added it, so a secret in
  // the current files (or staged ones) is always reported.
  const list = staged === "1"
    ? execFileSync("git", ["-C", root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
    : execFileSync("git", ["-C", root, "ls-files", "-z"]);
  let count = 0;
  for (const f of list.toString("utf8").split("\0").filter(Boolean)) {
    if (SENSITIVE_NAME.test(f) && !TEMPLATE_NAME.test(f)) {
      console.log(`${f}\t-\tsensitive-file-name`);
      count++;
    }
    let buf;
    try {
      buf = staged === "1"
        ? execFileSync("git", ["-C", root, "show", `:${f}`], { maxBuffer: 64 << 20 })
        : fs.readFileSync(path.join(root, f));
    } catch (e) {
      continue; // deleted in the working tree, or a submodule: nothing to read
    }
    if (buf.length > 5 << 20 || buf.includes(0)) continue; // binary or huge: not text
    const lines = buf.toString("utf8").split(/\r?\n/);
    lines.forEach((line, i) => {
      for (const rule of secretRulesFor(line, f)) {
        console.log(`${f}\t${i + 1}\t${rule}`);
        count++;
      }
    });
  }
  process.exitCode = count ? 10 : 0;
}

// secrets-history <root> <allow-file>: every added line in every commit reachable from any
// ref (all branches, tags, remotes, stash), plus sensitive file names ever added.
// Prints: commit \t file \t rule   (deduplicated)
function secretsHistory(root, allowFile) {
  const allow = loadAllow(allowFile);
  const seen = new Set();
  let count = 0;
  const report = (c, f, r) => {
    if (allowed(allow, r, f, c)) return;
    const k = `${c.slice(0, 12)}\t${f}\t${r}`;
    if (seen.has(k)) return;
    seen.add(k);
    console.log(k);
    count++;
  };
  const git = spawn("git", ["-C", root, "log", "--all", "-p", "--no-color", "--no-ext-diff",
    "--no-textconv", "--format=%x01%H", "-U0", "--diff-filter=AMR"], { stdio: ["ignore", "pipe", "inherit"] });
  const rl = readline.createInterface({ input: git.stdout, crlfDelay: Infinity });
  let commit = "", file = "";
  rl.on("line", (line) => {
    if (line.startsWith("\x01")) { commit = line.slice(1); file = ""; return; }
    if (line.startsWith("diff --git ")) {
      const m = / b\/(.*)$/.exec(line);
      file = m ? m[1] : "";
      if (SENSITIVE_NAME.test(file) && !TEMPLATE_NAME.test(file)) report(commit, file, "sensitive-file-name");
      return;
    }
    if (line.startsWith("+++") || !line.startsWith("+")) return;
    for (const rule of secretRulesFor(line.slice(1), file)) report(commit, file, rule);
  });
  git.on("close", (code) => {
    if (code !== 0) die(`git log failed (${code})`);
    scanMerges(root, report, () => { process.exitCode = count ? 10 : 0; });
  });
}

// `git log -p` shows no diff for merge commits, so a secret added while resolving a merge
// would be missed. --cc shows only the lines the merge result has that no parent had; each
// line starts with one column per parent, and a "+" in any column means "added here".
function scanMerges(root, report, done) {
  const git = spawn("git", ["-C", root, "log", "--all", "--merges", "--cc", "--no-color", "--no-ext-diff",
    "--no-textconv", "--format=%x01%H", "-U0"], { stdio: ["ignore", "pipe", "inherit"] });
  const rl = readline.createInterface({ input: git.stdout, crlfDelay: Infinity });
  let commit = "", file = "", cols = 2;
  rl.on("line", (line) => {
    if (line.startsWith("\x01")) { commit = line.slice(1); file = ""; return; }
    const h = /^diff --(?:cc|combined) (.*)$/.exec(line);
    if (h) { file = h[1]; return; }
    const hunk = /^(@{3,}) /.exec(line);
    if (hunk) { cols = hunk[1].length - 1; return; }
    if (!file || line.startsWith("+++") || line.startsWith("---")) return;
    const prefix = line.slice(0, cols);
    if (prefix.length < cols || !/^[ +-]+$/.test(prefix) || !prefix.includes("+") || prefix.includes("-")) return;
    for (const rule of secretRulesFor(line.slice(cols), file)) report(commit, file, rule);
  });
  git.on("close", (code) => {
    if (code !== 0) die(`git log --merges failed (${code})`);
    done();
  });
}

// gitleaks-summary <report.json>: commit, file:line, rule. The report is written with --redact,
// and even so this never prints Secret or Match.
function gitleaksSummary(file) {
  const raw = fs.readFileSync(file, "utf8").trim();
  const items = raw ? JSON.parse(raw) : [];
  const seen = new Set();
  for (const it of items) {
    const k = `${(it.Commit || "working-tree").slice(0, 12)}\t${it.File}:${it.StartLine}\t${it.RuleID}`;
    if (!seen.has(k)) { seen.add(k); console.log(k); }
  }
  process.exitCode = seen.size ? 10 : 0;
}

// ---------------------------------------------------------------- semgrep

// semgrep-judge <semgrep.json> <README.md>: compares hits with the "accepted" table of
// tools/semgrep/README.md. A row is: | `path` (note) | `rule` | hits | reason |
// Prints: NEW \t rule \t path:line   for hits over the accepted count, and
//         STALE \t rule \t path      for accepted rows with fewer hits than listed.
function semgrepJudge(jsonFile, readme) {
  const res = JSON.parse(fs.readFileSync(jsonFile, "utf8"));
  if ((res.errors || []).length) {
    for (const e of res.errors) console.log(`ERROR\t${e.type || "error"}\t${(e.message || "").split("\n")[0]}`);
  }
  const accepted = new Map();
  const md = fs.readFileSync(readme, "utf8");
  const section = md.split(/^## /m).find((s) => s.startsWith("Known false positives"));
  if (!section) die("accepted table not found in " + readme);
  for (const row of section.split(/\r?\n/)) {
    const cells = row.split("|").map((c) => c.trim());
    if (cells.length < 5) continue;
    const p = /`([^`]+\.kt)`/.exec(cells[1]);
    const r = /`([a-z0-9-]+)`/.exec(cells[2]);
    const n = parseInt(cells[3], 10);
    if (!p || !r || !Number.isInteger(n)) continue;
    const k = `${r[1]}\t${p[1]}`;
    accepted.set(k, (accepted.get(k) || 0) + n);
  }
  const groups = new Map();
  for (const h of res.results || []) {
    const rule = h.check_id.split(".").pop();
    const key = [...accepted.keys()].find((k) => {
      const [ar, ap] = k.split("\t");
      return ar === rule && h.path.endsWith(ap);
    }) || `${rule}\t${h.path}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(`${h.path}:${h.start.line}`);
  }
  let bad = (res.errors || []).length;
  for (const [k, hits] of groups) {
    const allow = accepted.get(k) || 0;
    if (hits.length > allow) {
      const rule = k.split("\t")[0];
      for (const h of hits) console.log(`NEW\t${rule}\t${h}`);
      bad++;
    }
  }
  for (const [k, n] of accepted) {
    const got = (groups.get(k) || []).length;
    if (got < n) console.log(`STALE\t${k.split("\t")[0]}\t${k.split("\t")[1]} (accepted ${n}, found ${got})`);
  }
  console.log(`TOTAL\t${(res.results || []).length}`);
  process.exitCode = bad ? 10 : 0;
}

// ---------------------------------------------------------------- docs links

// GitHub's heading anchors: lowercase, drop punctuation, spaces to hyphens, -1/-2 for repeats.
function anchorsOf(file, cache) {
  if (cache.has(file)) return cache.get(file);
  const text = fs.readFileSync(file, "utf8").replace(/```[\s\S]*?```/g, "");
  const set = new Set();
  const count = {};
  for (const m of text.matchAll(/^#{1,6}\s+(.*?)\s*#*\s*$/gm)) {
    const plain = m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/<[^>]+>/g, "").replace(/[`*_~]/g, "");
    const base = plain.trim().toLowerCase().replace(/[^\p{L}\p{N}\p{M} _-]/gu, "").replace(/ /g, "-");
    let id = base;
    if (count[base] !== undefined) { count[base]++; id = `${base}-${count[base]}`; } else count[base] = 0;
    set.add(id);
  }
  for (const m of text.matchAll(/<a\s+(?:name|id)="([^"]+)"/g)) set.add(m[1].toLowerCase());
  cache.set(file, set);
  return set;
}

// links <root> <file>...: every relative link and #anchor must resolve. Web links are not
// fetched (no network). Prints: file:line \t link \t problem
function links(root, files) {
  const cache = new Map();
  let bad = 0, total = 0;
  for (const rel of files) {
    const file = path.join(root, rel);
    const text = fs.readFileSync(file, "utf8");
    const masked = text.replace(/```[\s\S]*?```/g, (b) => b.replace(/[^\n]/g, " "))
      .replace(/`[^`\n]*`/g, (b) => " ".repeat(b.length));
    const re = /!?\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)|^\[[^\]\n]+\]:\s*<?(\S+?)>?(?:\s|$)/gm;
    let m;
    while ((m = re.exec(masked))) {
      const link = m[1] || m[2];
      if (/^[a-z][a-z0-9+.-]*:/i.test(link)) continue; // https:, mailto:, etc.
      total++;
      const line = masked.slice(0, m.index).split("\n").length;
      const [p, anchor] = link.split("#");
      let target = p ? path.resolve(path.dirname(file), decodeURIComponent(p)) : file;
      if (p && p.startsWith("/")) target = path.join(root, decodeURIComponent(p));
      if (!fs.existsSync(target)) { console.log(`${rel}:${line}\t${link}\tmissing target`); bad++; continue; }
      if (anchor && /\.md$/i.test(target) && !anchorsOf(target, cache).has(decodeURIComponent(anchor).toLowerCase())) {
        console.log(`${rel}:${line}\t${link}\tmissing anchor`); bad++;
      }
    }
  }
  console.log(`TOTAL\t${total}`);
  process.exitCode = bad ? 10 : 0;
}

// ---------------------------------------------------------------- manifest

// Protected broadcasts only the system can send: a receiver that only listens to these may
// be exported without a permission (it still has to check the action in code).
const PROTECTED_ACTIONS = new Set([
  "android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
  "android.intent.action.MY_PACKAGE_REPLACED", "android.intent.action.MY_PACKAGE_SUSPENDED",
  "android.intent.action.MY_PACKAGE_UNSUSPENDED", "android.intent.action.ACTION_SHUTDOWN",
  "android.intent.action.TIMEZONE_CHANGED", "android.intent.action.TIME_SET",
  "android.intent.action.LOCALE_CHANGED", "android.intent.action.APPLICATION_RESTRICTIONS_CHANGED",
]);

// manifest <app-manifest> [overlay...]: application attributes are checked in the first file
// (the merged manifest, or app/src/main); exported components in all. Prints FAIL/NOTE lines.
function manifest(files) {
  let bad = 0;
  const attr = (s, k) => (new RegExp(`android:${k}\\s*=\\s*"([^"]*)"`).exec(s) || [])[1];
  for (const f of files) {
    const x = fs.readFileSync(f, "utf8").replace(/<!--[\s\S]*?-->/g, "");
    const app = f === files[0] && /<application\b([^>]*)>/.exec(x);
    if (f === files[0] && !app) { console.log(`FAIL\t${f}\tno <application> element`); bad++; }
    if (app) {
      if (attr(app[1], "allowBackup") !== "false") { console.log(`FAIL\t${f}\tandroid:allowBackup is not "false"`); bad++; }
      if (attr(app[1], "usesCleartextTraffic") === "true") { console.log(`FAIL\t${f}\tandroid:usesCleartextTraffic="true"`); bad++; }
      if (attr(app[1], "debuggable") === "true") { console.log(`FAIL\t${f}\tandroid:debuggable="true"`); bad++; }
    }
    const re = /<(activity|activity-alias|service|receiver|provider)\b([^>]*?)(\/>|>([\s\S]*?)<\/\1>)/g;
    let m;
    while ((m = re.exec(x))) {
      const [, kind, attrs, , body = ""] = m;
      if (attr(attrs, "exported") !== "true" || attr(attrs, "permission")) continue;
      const name = attr(attrs, "name");
      if (kind.startsWith("activity") && /android\.intent\.category\.LAUNCHER/.test(body) && /android\.intent\.action\.MAIN/.test(body)) {
        console.log(`NOTE\t${f}\t${kind} ${name}: exported launcher activity (allowed)`);
        continue;
      }
      const actions = [...body.matchAll(/<action\s+android:name="([^"]+)"/g)].map((a) => a[1]);
      if (kind === "receiver" && actions.length && actions.every((a) => PROTECTED_ACTIONS.has(a))) {
        console.log(`NOTE\t${f}\treceiver ${name}: exported for protected broadcasts only (${actions.join(", ")}); its code must check the action`);
        continue;
      }
      console.log(`FAIL\t${f}\t${kind} ${name} is exported without android:permission`);
      bad++;
    }
  }
  process.exitCode = bad ? 10 : 0;
}

// cleartext <network_security_config.xml>: no cleartextTrafficPermitted="true" anywhere.
function cleartext(file) {
  const x = fs.readFileSync(file, "utf8").replace(/<!--[\s\S]*?-->/g, "");
  const n = (x.match(/cleartextTrafficPermitted\s*=\s*"true"/g) || []).length;
  if (n) console.log(`FAIL\t${file}\tcleartextTrafficPermitted="true" (${n})`);
  process.exitCode = n ? 10 : 0;
}

// ---------------------------------------------------------------- workflows

// workflows <allow-file> <file>...: action pins, permissions, persist-credentials.
// The allow-file lists the write permissions and kept credentials CLAUDE.md §11 approves:
//   permission <workflow-file> <job> <scope>          (scope may write)
//   persist-credentials <workflow-file> <job>         (checkout may keep the token)
function workflows(allowFile, files) {
  const allow = fs.existsSync(allowFile) ? fs.readFileSync(allowFile, "utf8").split(/\r?\n/)
    .filter((l) => l.trim() && !l.trim().startsWith("#")).map((l) => l.trim().split(/\s+/)) : [];
  const may = (kind, wf, job, scope) => allow.some((a) => a[0] === kind && a[1] === wf && a[2] === job && (kind !== "permission" || a[3] === scope));
  let bad = 0;
  const out = (sev, f, line, msg) => { console.log(`${sev}\t${f}:${line}\t${msg}`); if (sev === "FAIL") bad++; };
  for (const f of files) {
    const wf = path.basename(f);
    const lines = fs.readFileSync(f, "utf8").split(/\r?\n/);
    const indent = (l) => l.length - l.trimStart().length;
    // Block under a key at a given line: following lines with a larger indent.
    const block = (i) => {
      const res = [];
      for (let j = i + 1; j < lines.length; j++) {
        if (lines[j].trim() === "" || lines[j].trim().startsWith("#")) continue;
        if (indent(lines[j]) <= indent(lines[i])) break;
        res.push([j, lines[j]]);
      }
      return res;
    };
    const perms = (i) => {
      const inline = /permissions:\s*(\S.*)$/.exec(lines[i].replace(/\s+#.*$/, ""));
      if (inline) return [[i, inline[1].trim(), null]];
      return block(i).map(([j, l]) => {
        const m = /^\s*([a-z-]+):\s*([a-z-]+)/.exec(l);
        return m ? [j, m[2], m[1]] : [j, "?", l.trim()];
      });
    };
    let topPerms = false, job = null, jobsIndent = -1;
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const l = raw.replace(/\s+#.*$/, "");
      if (/\bpull_request_target\b/.test(l)) {
        out("FAIL", wf, i + 1, "pull_request_target runs with secrets on untrusted code");
      }
      if (/^permissions:/.test(l)) {
        topPerms = true;
        for (const [j, val, scope] of perms(i)) {
          if (!["read", "none"].includes(val) && !(val === "{}")) out("FAIL", wf, j + 1, `workflow-level permission ${scope || ""}: ${val} (must be read or none)`);
        }
      }
      if (/^jobs:/.test(l)) { jobsIndent = 0; continue; }
      if (jobsIndent === 0 && /^ {2}[A-Za-z0-9_-]+:\s*$/.test(l)) job = l.trim().slice(0, -1);
      if (job && /^ {4}permissions:/.test(l)) {
        for (const [j, val, scope] of perms(i)) {
          if (val === "write-all" || (val === "write" && !may("permission", wf, job, scope))) {
            out("FAIL", wf, j + 1, `job ${job}: ${scope || ""}: ${val} is not on the approved list (CLAUDE.md §11)`);
          }
        }
      }
      const u = /^\s*-?\s*uses:\s*["']?([^"'\s]+)/.exec(l);
      if (u) {
        const ref = u[1];
        if (ref.startsWith("./")) continue;
        if (ref.startsWith("docker://")) {
          if (!/@sha256:[0-9a-f]{64}$/.test(ref)) out("FAIL", wf, i + 1, `${ref} is not pinned to a digest`);
          continue;
        }
        if (!/@[0-9a-f]{40}$/.test(ref)) out("FAIL", wf, i + 1, `${ref} is not pinned to a full commit SHA`);
        if (/^actions\/checkout@/.test(ref)) {
          // A step runs from its "- " line to the next line indented at or above that dash.
          let start = i;
          while (start > 0 && !/^\s*-\s/.test(lines[start])) start--;
          const dash = indent(lines[start]);
          let pc = null;
          for (let j = start; j < lines.length; j++) {
            const t = lines[j];
            if (j > start && t.trim() !== "" && indent(t) <= dash) break;
            const pm = /^\s*-?\s*persist-credentials:\s*(\S+)/.exec(t.replace(/\s+#.*$/, ""));
            if (pm) pc = pm[1].replace(/["']/g, "");
          }
          if (pc !== "false" && !may("persist-credentials", wf, job)) {
            out("FAIL", wf, i + 1, `job ${job}: checkout without persist-credentials: false`);
          } else if (pc !== "false") {
            out("NOTE", wf, i + 1, `job ${job}: keeps checkout credentials (approved: CLAUDE.md §11)`);
          }
        }
      }
    }
    if (!topPerms) out("FAIL", wf, 1, "no workflow-level permissions block (the default token may write)");
  }
  process.exitCode = bad ? 10 : 0;
}

// ---------------------------------------------------------------- agent settings

// agent-settings <settings.json>: valid JSON; permissions hold deny rules only.
function agentSettings(file) {
  let s;
  try { s = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { console.log(`FAIL\tnot valid JSON: ${e.message}`); process.exitCode = 10; return; }
  const p = s.permissions || {};
  let bad = 0;
  for (const k of Object.keys(p)) {
    if (k === "deny") continue;
    if (Array.isArray(p[k]) && p[k].length === 0) continue;
    console.log(`FAIL\tpermissions.${k} is set (only deny rules belong in the shared file)`); bad++;
  }
  for (const k of ["hooks", "env", "apiKeyHelper", "enableAllProjectMcpServers", "enabledMcpjsonServers"]) {
    if (s[k] !== undefined) { console.log(`FAIL\t${k} is set in the shared file (runs or exposes things for every contributor)`); bad++; }
  }
  const deny = Array.isArray(p.deny) ? p.deny : [];
  if (!deny.length) { console.log("FAIL\tno deny rules"); bad++; }
  console.log(`DENY\t${deny.length}`);
  process.exitCode = bad ? 10 : 0;
}

// ---------------------------------------------------------------- dispatch

switch (cmd) {
  case "secrets-files": secretsFiles(args[0], args[1]); break;
  case "secrets-history": secretsHistory(args[0], args[1]); break;
  case "gitleaks-summary": gitleaksSummary(args[0]); break;
  case "semgrep-judge": semgrepJudge(args[0], args[1]); break;
  case "links": links(args[0], args.slice(1)); break;
  case "manifest": manifest(args); break;
  case "cleartext": cleartext(args[0]); break;
  case "workflows": workflows(args[0], args.slice(1)); break;
  case "agent-settings": agentSettings(args[0]); break;
  default: die(`unknown command: ${cmd}`);
}
