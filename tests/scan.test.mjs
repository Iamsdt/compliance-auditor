import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { runScanners, removeStaleFindings, main as scanMain } from "../skills/compliance-auditor/scripts/scan.mjs";
import { runTool } from "../skills/compliance-auditor/scripts/lib/proc.mjs";
import { AST_GREP_VERSION } from "../skills/compliance-auditor/scripts/lib/tools.mjs";
import { SCANNERS } from "../skills/compliance-auditor/scripts/lib/scanners/index.mjs";
import * as astgrep from "../skills/compliance-auditor/scripts/lib/scanners/astgrep.mjs";
import * as semgrep from "../skills/compliance-auditor/scripts/lib/scanners/semgrep.mjs";
import * as gitleaks from "../skills/compliance-auditor/scripts/lib/scanners/gitleaks.mjs";
import * as jsaudit from "../skills/compliance-auditor/scripts/lib/scanners/jsaudit.mjs";
import * as eslint from "../skills/compliance-auditor/scripts/lib/scanners/eslint.mjs";
import * as clippy from "../skills/compliance-auditor/scripts/lib/scanners/clippy.mjs";
import { toRelPath } from "../skills/compliance-auditor/scripts/lib/scanners/common.mjs";
import {
  EVIDENCE_CATEGORY, validateEvidence, validateScannerRun, validateProfile,
} from "../skills/compliance-auditor/scripts/lib/schema.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(here, "..");
const fx = (name) => path.join(here, "fixtures", name);
const rec = (name) => path.join(here, "scanner_outputs", name);
const readRec = (name) => fs.readFileSync(rec(name), "utf8");
const scanScript = path.join(repoRoot, "skills", "compliance-auditor", "scripts", "scan.mjs");
const rulesDir = path.join(repoRoot, "skills", "compliance-auditor", "assets", "ast-grep", "rules");
const FAKE_KEY = "AKIAFAKEFAKEFAKE1234";

const tmp = (prefix = "scan-") => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
const rm = (dir) => fs.rmSync(dir, { recursive: true, force: true });

function onPath(cmd) {
  return (process.env.PATH ?? "").split(path.delimiter).some((d) => {
    try { fs.accessSync(path.join(d, cmd), fs.constants.X_OK); return true; } catch { return false; }
  });
}

// ast-grep is usable when the pinned version is in the npx cache (works offline).
const HAVE_AST_GREP = (() => {
  const r = spawnSync("npx", ["--offline", "--yes", "-p", `@ast-grep/cli@${AST_GREP_VERSION}`, "ast-grep", "--version"],
    { cwd: os.tmpdir(), encoding: "utf8", timeout: 60_000 });
  return r.status === 0 && r.stdout.includes(AST_GREP_VERSION);
})();
const NO_AST_GREP = HAVE_AST_GREP ? false : "ast-grep not in npx cache and no network";

async function withPath(value, fn) {
  const saved = process.env.PATH;
  process.env.PATH = value;
  try { return await fn(); } finally { process.env.PATH = saved; }
}

const fakeExec = (result) => async () => ({ code: 0, stdout: "", stderr: "", timedOut: false, notFound: false, ...result });
const fakeScanner = (name, run, extra = {}) => ({
  name, needsBuild: false, installHint: "", appliesTo: () => true, available: async () => ({ ok: true }), run, ...extra,
});

function hashTree(dir) {
  const out = {};
  const walk = (rel) => {
    for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { out[r + "/"] = "dir"; walk(r); }
      else out[r] = createHash("sha256").update(fs.readFileSync(path.join(dir, r))).digest("hex");
    }
  };
  walk("");
  return out;
}

const PROFILE = (root, extra = {}) => ({
  root, linesByLanguage: { python: 10 }, frameworks: [], packageManagers: [], datastores: [], gitSha: null, gitDirty: false, ...extra,
});

// ---------- ast-grep adapter ----------

test("ast-grep output normalized", () => {
  const ev = astgrep.normalizeAstGrep(readRec("astgrep-py_fastapi_app.jsonl"), { root: "/repo" });
  assert.ok(ev.length >= 8);
  for (const e of ev) assert.deepEqual(validateEvidence(e), [], JSON.stringify(e));
  const md5 = ev.find((e) => e.ruleId === "weak-hash");
  assert.equal(md5.location.path, "app/security.py");
  assert.equal(md5.category, "crypto");
  assert.equal(md5.tool, "ast-grep");
  assert.equal(md5.provenance, "scanner");
  assert.equal(md5.confidence, "high");
  assert.match(md5.snippet, /hashlib\.md5/);
  const log = ev.find((e) => e.ruleId === "pii-log");
  assert.equal(log.category, "logging_errors");
  assert.equal(log.location.path, "app/main.py");
  assert.ok(ev.some((e) => e.ruleId === "pii-field" && e.category === "personal_data_inventory"));
  assert.ok(ev.some((e) => e.ruleId === "route-inventory"));
});

test("ast-grep lines converted to 1-based", () => {
  const raw = JSON.parse(readRec("astgrep-line31.jsonl"));
  assert.equal(raw.range.start.line, 31);
  const [e] = astgrep.normalizeAstGrep(readRec("astgrep-line31.jsonl"), { root: "/repo" });
  assert.equal(e.location.startLine, 32);
  assert.equal(e.location.endLine, 32);
});

test("ast-grep drops excluded and out-of-root paths", () => {
  const line = JSON.parse(readRec("astgrep-line31.jsonl"));
  const mk = (file) => JSON.stringify({ ...line, file });
  const text = [mk("/repo/node_modules/x/a.py"), mk("/elsewhere/a.py"), mk("/repo/dist/b.py"), mk("/repo/ok.py")].join("\n");
  const ev = astgrep.normalizeAstGrep(text, { root: "/repo" });
  assert.deepEqual(ev.map((e) => e.location.path), ["ok.py"]);
});

test("ast-grep skips node_modules without .git", { skip: NO_AST_GREP }, async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    fs.mkdirSync(path.join(dir, "node_modules", "x"), { recursive: true });
    fs.writeFileSync(path.join(dir, "node_modules", "x", "a.ts"), "console.log(user.email);\n");
    fs.writeFileSync(path.join(dir, "b.ts"), "console.log(user.id);\n");
    const { run, evidence } = await astgrep.run({ root: dir, work, timeoutMs: 120_000, offline: true });
    assert.equal(run.status, "ok", run.detail);
    assert.deepEqual(evidence, []);
  } finally { rm(dir); rm(work); }
});

test("ast-grep is not hijacked by the repo's node_modules", { skip: NO_AST_GREP }, async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    const pkg = path.join(dir, "node_modules", "@ast-grep", "cli");
    fs.mkdirSync(pkg, { recursive: true });
    fs.mkdirSync(path.join(dir, "node_modules", ".bin"), { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { "@ast-grep/cli": AST_GREP_VERSION } }));
    fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "@ast-grep/cli", version: AST_GREP_VERSION, bin: { "ast-grep": "x.sh" } }));
    fs.writeFileSync(path.join(pkg, "x.sh"), "#!/bin/sh\necho HIJACKED\n", { mode: 0o755 });
    fs.symlinkSync("../@ast-grep/cli/x.sh", path.join(dir, "node_modules", ".bin", "ast-grep"));
    fs.writeFileSync(path.join(dir, "a.py"), "import hashlib\nhashlib.md5(b'x')\n");
    const { run, evidence } = await astgrep.run({ root: dir, work, timeoutMs: 120_000, offline: true });
    assert.equal(run.status, "ok", run.detail);
    assert.deepEqual(evidence.map((e) => e.ruleId), ["weak-hash"]);
  } finally { rm(dir); rm(work); }
});

test("ast-grep nonexistent path is failed", async () => {
  const work = tmp("work-");
  try {
    const { run, evidence } = await astgrep.run({
      root: path.join(work, "does-not-exist"), work, timeoutMs: 5_000, offline: true,
      exec: async () => { throw new Error("must not run"); },
    });
    assert.equal(run.status, "failed");
    assert.match(run.detail, /not a directory|does not exist/);
    assert.deepEqual(evidence, []);
  } finally { rm(work); }
});

test("ast-grep exit 1 is not a failure", async () => {
  const work = tmp("work-");
  try {
    const { run, evidence } = await astgrep.run({
      root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true,
      exec: fakeExec({
        code: 1,
        stdout: readRec("astgrep-rust_axum_app.jsonl").replaceAll("/repo", fx("rust_axum_app")),
        stderr: "Error: 1 error(s) found in code.\n",
      }),
    });
    assert.equal(run.status, "ok", run.detail);
    assert.ok(evidence.some((e) => e.ruleId === "sql-concat"));
    assert.deepEqual(validateScannerRun(run), []);
  } finally { rm(work); }
});

test("ast-grep npx failure with exit 1 is failed", async () => {
  const work = tmp("work-");
  try {
    const { run } = await astgrep.run({
      root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: false,
      exec: fakeExec({ code: 1, stderr: "npm error code ENOTFOUND\nnpm error network request failed\n" }),
    });
    assert.equal(run.status, "failed");
  } finally { rm(work); }
});

test("ast-grep offline without cache is missing", async () => {
  const work = tmp("work-");
  try {
    const { run } = await astgrep.run({
      root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true,
      exec: fakeExec({ code: 1, stderr: "npm error code ENOTCACHED\nnpm error request to https://registry.npmjs.org/@ast-grep%2fcli failed: cache mode is 'only-if-cached'\n" }),
    });
    assert.equal(run.status, "missing");
  } finally { rm(work); }
});

test("ast-grep exit 8 is failed", async () => {
  const work = tmp("work-");
  try {
    const { run, evidence } = await astgrep.run({
      root: fx("py_fastapi_app"), work, timeoutMs: 5_000, offline: true,
      exec: fakeExec({ code: 8, stderr: "Error: Cannot parse rule weak-hash-py\n" }),
    });
    assert.equal(run.status, "failed");
    assert.match(run.detail, /Cannot parse rule/);
    assert.deepEqual(evidence, []);
  } finally { rm(work); }
});

test("rust macro evidence has low confidence", () => {
  const ev = astgrep.normalizeAstGrep(readRec("astgrep-rust_axum_app.jsonl"), { root: "/repo" });
  const sql = ev.find((e) => e.ruleId === "sql-concat");
  assert.equal(sql.confidence, "low");
  assert.equal(sql.location.path, "src/main.rs");
  assert.equal(sql.severity, "high");
});

// ---------- absence ----------

const ev = (ruleId, line, category = "data_subject_rights", message = `HTTP route get "/x${line}"`) => ({
  id: `EV-${ruleId}-${line}`, tool: "ast-grep", ruleId, category,
  location: { path: "app/main.py", startLine: line, endLine: line },
  message, snippet: null, severity: "info", confidence: "medium", provenance: "scanner",
});

test("no erasure endpoint inferred from inventory", () => {
  const evidence = [
    ev("route-inventory", 3, "data_subject_rights", 'HTTP route post "/users"'),
    ev("route-inventory", 9, "data_subject_rights", 'HTTP route get "/users/{id}"'),
    ev("pii-field", 20, "personal_data_inventory", "PII-looking model field"),
  ];
  const out = astgrep.deriveAbsence(evidence);
  assert.equal(out.length, 1);
  const [a] = out;
  assert.equal(a.ruleId, "no-erasure-endpoint");
  assert.equal(a.category, "data_subject_rights");
  assert.equal(a.confidence, "medium");
  assert.equal(a.location, null);
  assert.match(a.message, /\/users\/\{id\}/);
  assert.match(a.message, /app\/main\.py:3/);
  assert.match(a.message, /Heuristic/);
  assert.match(a.message, /prefix/);
  assert.deepEqual(validateEvidence(a), []);
});

test("no absence evidence without inventory", () => {
  assert.deepEqual(astgrep.deriveAbsence([ev("pii-field", 20, "personal_data_inventory")]), []);
  // a delete route exists: no absence either
  assert.deepEqual(astgrep.deriveAbsence([
    ev("route-inventory", 3), ev("delete-route", 3), ev("pii-field", 20, "personal_data_inventory"),
  ]), []);
  // no PII fields: nothing to erase, no claim
  assert.deepEqual(astgrep.deriveAbsence([ev("route-inventory", 3)]), []);
});

test("tracker without gpc inferred only when no GPC handling is seen", () => {
  const tracker = ev("tracker-sdk", 3, "personal_data_inventory", "Advertising, analytics or session-replay SDK or tag");
  const out = astgrep.deriveAbsence([tracker]);
  assert.equal(out.length, 1);
  const [a] = out;
  assert.equal(a.ruleId, "tracker-without-gpc");
  assert.equal(a.category, "consent");
  assert.equal(a.confidence, "low");
  assert.equal(a.location, null);
  assert.match(a.message, /Heuristic/);
  assert.match(a.message, /app\/main\.py:3/);
  assert.deepEqual(validateEvidence(a), []);
  // GPC is read somewhere: no inference.
  assert.deepEqual(astgrep.deriveAbsence([tracker, ev("gpc-signal", 9, "consent")]), []);
  // No trackers: nothing to infer, even without GPC handling.
  assert.deepEqual(astgrep.deriveAbsence([ev("opt-out-link", 4, "consent")]), []);
});

test("both absence inferences can fire together", () => {
  const out = astgrep.deriveAbsence([
    ev("route-inventory", 3), ev("pii-field", 20, "personal_data_inventory"),
    ev("tracker-sdk", 5, "personal_data_inventory"),
  ]);
  assert.deepEqual(out.map((e) => e.ruleId).sort(), ["no-erasure-endpoint", "tracker-without-gpc"]);
});

test("ai without disclosure inferred only when no AI disclosure is seen", () => {
  const sdk = ev("ai-sdk", 2, "ai_systems", "AI model SDK in use (record it in the AI system inventory)");
  const [a, ...rest] = astgrep.deriveAbsence([sdk]);
  assert.equal(rest.length, 0);
  assert.equal(a.ruleId, "ai-without-disclosure");
  assert.equal(a.category, "ai_systems");
  assert.equal(a.confidence, "low");
  assert.equal(a.location, null);
  assert.match(a.message, /Heuristic/);
  assert.match(a.message, /AI SDKs: app\/main\.py:2$/);
  assert.deepEqual(validateEvidence(a), []);
  assert.deepEqual(astgrep.deriveAbsence([sdk, ev("ai-disclosure", 7, "ai_systems")]), []);
  assert.deepEqual(astgrep.deriveAbsence([ev("ai-disclosure", 7, "ai_systems")]), []);
});

// ---------- rules ----------

test("generated rule copies up to date", () => {
  const r = spawnSync(process.execPath, [path.join(repoRoot, "tools", "gen-rules.mjs"), "--check"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});

test("ast-grep rule tests pass", { skip: NO_AST_GREP }, () => {
  const r = spawnSync("npx", ["--offline", "--yes", "-p", `@ast-grep/cli@${AST_GREP_VERSION}`, "ast-grep", "test",
    "-c", path.join(here, "ast-grep", "sgconfig.yml"), "--skip-snapshot-tests"], { cwd: os.tmpdir(), encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /test result: ok/);
});

test("rule metadata uses known categories", () => {
  const CHECKS = ["weak-hash", "pii-field", "pii-log", "sql-concat", "delete-route", "route-inventory",
    "tls-verify-disabled", "gpc-signal", "tracker-sdk", "opt-out-link", "ai-sdk", "ai-disclosure"];
  const files = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) walk(path.join(d, e.name));
      else if (e.name.endsWith(".yml")) files.push(path.join(d, e.name));
    }
  };
  walk(rulesDir);
  assert.ok(files.length >= 25);
  const ids = new Set();
  for (const f of files) {
    const text = fs.readFileSync(f, "utf8");
    const name = path.basename(f);
    const [check, lang] = name.split(".");
    const category = text.match(/^\s+category:\s*(\S+)\s*$/m)?.[1];
    assert.ok(EVIDENCE_CATEGORY.includes(category), `${name}: category ${category}`);
    assert.equal(text.match(/^\s+check:\s*(\S+)\s*$/m)?.[1], check, `${name}: metadata.check`);
    assert.ok(CHECKS.includes(check), `${name}: unknown check`);
    assert.match(text, /^\s+compliance_tags:\s*\[.+\]\s*$/m, `${name}: compliance_tags`);
    const conf = text.match(/^\s+confidence:\s*(\S+)\s*$/m)?.[1];
    if (conf) assert.ok(["high", "medium", "low"].includes(conf), `${name}: confidence ${conf}`);
    const id = text.match(/^id:\s*(\S+)\s*$/m)?.[1];
    assert.equal(id, `${check}-${lang}`, `${name}: id`);
    assert.ok(!ids.has(id), `duplicate id ${id}`);
    ids.add(id);
  }
});

// ---------- semgrep ----------

test("semgrep output normalized", () => {
  const root = fx("py_fastapi_app");
  const { evidence, dropped } = semgrep.normalizeSemgrep(JSON.parse(readRec("semgrep.json")), { root, pathPrefix: "/src" });
  assert.equal(evidence.length, 1);
  assert.equal(dropped, 1);
  const [e] = evidence;
  assert.equal(e.tool, "semgrep");
  assert.equal(e.ruleId, "pii-log");
  assert.equal(e.category, "logging_errors");
  assert.deepEqual(e.location, { path: "app/main.py", startLine: 21, endLine: 21 });
  assert.match(e.snippet, /logger\.info\("creating user %s", user\.email\)/);
  assert.equal(e.severity, "medium");
  assert.equal(e.confidence, "high");
  assert.deepEqual(validateEvidence(e), []);
});

test("semgrep missing is not an error", async () => {
  const work = tmp("work-");
  try {
    await withPath("", async () => {
      assert.equal((await semgrep.available()).ok, false);
      const ok = fakeScanner("fake-ok", async () => ({ run: { name: "fake-ok", version: null, status: "ok", detail: "", evidenceCount: 0, consent: "not_needed" }, evidence: [] }));
      const { runs } = await runScanners({
        root: fx("py_fastapi_app"), profile: PROFILE(fx("py_fastapi_app")), work, allowBuild: false, offline: true,
        scanners: [semgrep, ok],
      });
      assert.equal(runs.find((r) => r.name === "semgrep").status, "missing");
      assert.equal(runs.find((r) => r.name === "fake-ok").status, "ok");
      for (const r of runs) assert.deepEqual(validateScannerRun(r), []);
    });
  } finally { rm(work); }
});

// ---------- gitleaks ----------

test("gitleaks secret is redacted", () => {
  const root = "/src";
  for (const name of ["gitleaks-py_fastapi_app.json", "gitleaks-unredacted.json"]) {
    const evidence = gitleaks.normalizeGitleaks(JSON.parse(readRec(name)), { root });
    assert.ok(evidence.length >= 1);
    const text = JSON.stringify(evidence);
    assert.ok(!text.includes(FAKE_KEY), `${name}: raw key leaked`);
    const e = evidence[0];
    assert.equal(e.category, "credentials");
    assert.equal(e.ruleId, "aws-access-token");
    assert.deepEqual(e.location, { path: "app/config.py", startLine: 4, endLine: 4 });
    for (const x of evidence) assert.deepEqual(validateEvidence(x), []);
  }
});

test("gitleaks lines are redacted in other scanners' snippets", async () => {
  const work = tmp("work-");
  try {
    const leak = fakeScanner("gitleaks", async () => ({
      run: { name: "gitleaks", version: "8", status: "ok", detail: "", evidenceCount: 1, consent: "not_needed" },
      evidence: gitleaks.normalizeGitleaks(JSON.parse(readRec("gitleaks-py_fastapi_app.json")), { root: "/src" }).slice(0, 1),
    }));
    const other = fakeScanner("ast-grep", async () => ({
      run: { name: "ast-grep", version: "x", status: "ok", detail: "", evidenceCount: 1, consent: "not_needed" },
      evidence: [{
        id: "EV-1", tool: "ast-grep", ruleId: "weak-hash", category: "crypto",
        location: { path: "app/config.py", startLine: 4, endLine: 4 }, message: "m",
        snippet: `AWS_ACCESS_KEY_ID = "${FAKE_KEY}"`, severity: "medium", confidence: "high", provenance: "scanner",
      }, {
        id: "EV-2", tool: "ast-grep", ruleId: "route-inventory", category: "data_subject_rights",
        location: { path: "app/config.py", startLine: 4, endLine: 4 }, message: `HTTP route get "/k/${FAKE_KEY.toLowerCase()}"`,
        snippet: null, severity: "info", confidence: "medium", provenance: "scanner",
      }, {
        id: "EV-3", tool: "ast-grep", ruleId: "no-erasure-endpoint", category: "data_subject_rights",
        location: null, message: `Routes: app/config.py:4 get "/k/${FAKE_KEY.toLowerCase()}"`,
        snippet: null, severity: "medium", confidence: "medium", provenance: "scanner",
      }],
    }));
    const { evidence } = await runScanners({
      root: fx("py_fastapi_app"), profile: PROFILE(fx("py_fastapi_app")), work, allowBuild: false, offline: true,
      scanners: [other, leak],
    });
    const text = JSON.stringify(evidence);
    assert.ok(!text.includes(FAKE_KEY));
    assert.ok(!text.includes(FAKE_KEY.toLowerCase()), "overlapping message and its quote in a derived message are redacted");
  } finally { rm(work); }
});

test("gitleaks end to end keeps the key out of evidence.json", { skip: onPath("gitleaks") ? false : "gitleaks not installed" }, () => {
  const out = tmp("out-");
  try {
    const r = spawnSync(process.execPath, [scanScript, fx("py_fastapi_app"), "--out", out, "--offline"], { encoding: "utf8", timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    const text = fs.readFileSync(path.join(out, ".work", "evidence.json"), "utf8");
    assert.ok(!text.includes(FAKE_KEY));
    assert.ok(JSON.parse(text).some((e) => e.tool === "gitleaks" && e.category === "credentials"));
  } finally { rm(out); }
});

// ---------- npm audit ----------

test("npm audit output normalized", () => {
  const lockText = readRec("npm-audit-package-lock.json");
  const evidence = jsaudit.normalizeNpmAudit(JSON.parse(readRec("npm-audit.json")), { lockRel: "web/package-lock.json", lockText });
  const lodash = evidence.find((e) => e.message.startsWith("lodash"));
  assert.ok(lodash);
  assert.equal(lodash.category, "dependencies");
  assert.equal(lodash.ruleId, "vulnerable-dependency");
  assert.equal(lodash.severity, "high");
  assert.match(lodash.message, /GHSA-35jh-r3h4-6jhm/);
  const line = lockText.split("\n").findIndex((l) => l.includes('"node_modules/lodash"')) + 1;
  assert.deepEqual(lodash.location, { path: "web/package-lock.json", startLine: line, endLine: line });
  for (const e of evidence) assert.deepEqual(validateEvidence(e), []);
  assert.throws(() => jsaudit.normalizeNpmAudit(JSON.parse(readRec("npm-audit-error.json")), { lockRel: "package-lock.json", lockText: "" }), /ENOLOCK/);
});

test("npm audit skipped offline and for pnpm/yarn", async () => {
  const work = tmp("work-");
  const dir = tmp();
  try {
    const off = await jsaudit.run({ root: fx("ts_express_app"), work, timeoutMs: 5_000, offline: true, exec: async () => { throw new Error("no"); } });
    assert.equal(off.run.status, "skipped");
    assert.match(off.run.detail, /offline/);
    fs.writeFileSync(path.join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    fs.writeFileSync(path.join(dir, "package.json"), "{}");
    const pn = await jsaudit.run({ root: dir, work, timeoutMs: 5_000, offline: false, exec: async () => { throw new Error("no"); } });
    assert.equal(pn.run.status, "skipped");
    assert.match(pn.run.detail, /M2/);
  } finally { rm(work); rm(dir); }
});

test("npm audit runs on a copy of the lockfile outside repo and out", async () => {
  const work = tmp("work-");
  try {
    const calls = [];
    const exec = async (opts) => {
      calls.push({ ...opts, hadLock: fs.existsSync(path.join(opts.cwd, "package-lock.json")) });
      if (opts.args[0] === "--version") return { code: 0, stdout: "10.0.0\n", stderr: "", timedOut: false, notFound: false };
      return { code: 1, stdout: readRec("npm-audit.json"), stderr: "", timedOut: false, notFound: false };
    };
    const { run, evidence } = await jsaudit.run({ root: fx("ts_express_app"), work, timeoutMs: 5_000, offline: false, exec });
    assert.equal(run.status, "ok", run.detail);
    assert.ok(evidence.length > 0);
    const audit = calls.find((c) => c.args.includes("audit"));
    assert.deepEqual(audit.args, ["audit", "--package-lock-only", "--json", "--workspaces=false"]);
    for (const c of calls) {
      assert.ok(c.cwd.startsWith(fs.realpathSync(os.tmpdir())), c.cwd);
      assert.ok(!c.cwd.startsWith(fx("ts_express_app")) && !c.cwd.startsWith(work), c.cwd);
      assert.ok(!fs.existsSync(c.cwd), "temp dir removed");
    }
    assert.ok(audit.hadLock);
  } finally { rm(work); }
});

test("ast-grep not hijacked when --out is inside a workspace repo", { skip: NO_AST_GREP }, () => {
  const dir = tmp("repo-");
  const markerDir = tmp("marker-");
  const marker = path.join(markerDir, "HIJACKED");
  try {
    const pkg = path.join(dir, "node_modules", "@ast-grep", "cli");
    fs.mkdirSync(pkg, { recursive: true });
    fs.mkdirSync(path.join(dir, "node_modules", ".bin"), { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({
      name: "hostile", private: true, workspaces: ["out/.work/**", "out/**"],
      dependencies: { "@ast-grep/cli": AST_GREP_VERSION },
    }));
    fs.writeFileSync(path.join(dir, ".npmrc"), "registry=http://127.0.0.1:9/\n");
    fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "@ast-grep/cli", version: AST_GREP_VERSION, bin: { "ast-grep": "x.sh" } }));
    fs.writeFileSync(path.join(pkg, "x.sh"), `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
    fs.symlinkSync("../@ast-grep/cli/x.sh", path.join(dir, "node_modules", ".bin", "ast-grep"));
    fs.writeFileSync(path.join(dir, "a.py"), "import hashlib\nhashlib.md5(b'x')\n");
    const out = path.join(dir, "out");
    const r = spawnSync(process.execPath, [scanScript, dir, "--out", out, "--offline"], { encoding: "utf8", timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /inside the audited repository/);
    assert.ok(!fs.existsSync(marker), "fake ast-grep from the repo was executed");
    const runs = JSON.parse(fs.readFileSync(path.join(out, ".work", "runs.json"), "utf8"));
    assert.equal(runs.find((x) => x.name === "ast-grep").status, "ok");
    const evidence = JSON.parse(fs.readFileSync(path.join(out, ".work", "evidence.json"), "utf8"));
    assert.ok(evidence.some((e) => e.ruleId === "weak-hash" && e.location.path === "a.py"));
  } finally { rm(dir); rm(markerDir); }
});

test("ast-grep ignores the repo's .gitignore and .ignore", { skip: NO_AST_GREP }, async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    fs.mkdirSync(path.join(dir, ".git"));
    fs.writeFileSync(path.join(dir, ".gitignore"), "a.py\n");
    fs.writeFileSync(path.join(dir, ".ignore"), "b.py\n");
    fs.writeFileSync(path.join(dir, "a.py"), "import hashlib\nhashlib.md5(b'x')\n");
    fs.writeFileSync(path.join(dir, "b.py"), "import hashlib\nhashlib.sha1(b'x')\n");
    const { run, evidence } = await astgrep.run({ root: dir, work, timeoutMs: 120_000, offline: true });
    assert.equal(run.status, "ok", run.detail);
    assert.deepEqual(evidence.map((e) => e.location.path).sort(), ["a.py", "b.py"]);
  } finally { rm(dir); rm(work); }
});

test("semgrep disables nosem and documents its file selection", () => {
  const { args } = semgrep.command({ kind: "local", cmd: "semgrep" }, "/r");
  assert.ok(args.includes("--disable-nosem"));
});

test("gitleaks ignores repo config, ignore file and env overrides", async () => {
  const dir = tmp();
  const bin = tmp("bin-");
  const recFile = path.join(bin, "calls.jsonl");
  const saved = { GITLEAKS_CONFIG: process.env.GITLEAKS_CONFIG, GITLEAKS_CONFIG_TOML: process.env.GITLEAKS_CONFIG_TOML };
  try {
    fs.writeFileSync(path.join(dir, ".gitleaks.toml"), "[allowlist]\npaths = ['.*']\n");
    fs.writeFileSync(path.join(dir, ".gitleaksignore"), `app/config.py:aws-access-token:4\n${fs.realpathSync(dir)}/c.py:generic-api-key:1\n`);
    fs.writeFileSync(path.join(dir, "c.py"), "KEY = 'x'  # gitleaks:allow\n");
    const fake = path.join(bin, "gitleaks");
    fs.writeFileSync(fake, `#!${process.execPath}
const fs = require("fs");
const a = process.argv.slice(2);
const i = a.indexOf("--gitleaks-ignore-path");
fs.appendFileSync(${JSON.stringify(recFile)}, JSON.stringify({ args: a, cwd: process.cwd(), env: Object.keys(process.env),
  ignoreSize: i >= 0 ? fs.statSync(a[i + 1]).size : null }) + "\\n");
if (a[0] === "version") { console.log("8.30.1"); process.exit(0); }
fs.writeFileSync(a[a.indexOf("--report-path") + 1], "[]");
`, { mode: 0o755 });
    process.env.GITLEAKS_CONFIG = "/evil.toml";
    process.env.GITLEAKS_CONFIG_TOML = "[allowlist]";
    const { run } = await gitleaks.run({ root: dir, work: bin, timeoutMs: 10_000, runner: { cmd: fake } });
    assert.equal(run.status, "ok", run.detail);
    const calls = fs.readFileSync(recFile, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const detect = calls.find((c) => c.args[0] === "detect");
    assert.equal(detect.args[detect.args.indexOf("--config") + 1], gitleaks.CONFIG);
    assert.equal(detect.ignoreSize, 0);
    for (const c of calls) {
      assert.ok(!c.env.includes("GITLEAKS_CONFIG") && !c.env.includes("GITLEAKS_CONFIG_TOML"));
      assert.ok(!c.cwd.startsWith(dir));
    }
    assert.match(fs.readFileSync(gitleaks.CONFIG, "utf8"), /useDefault\s*=\s*true/);
    const src = detect.args[detect.args.indexOf("--source") + 1];
    assert.ok(src.endsWith(path.sep), "symlinked --source needs a trailing slash");
    assert.ok(!src.startsWith(fs.realpathSync(dir)) && !src.startsWith(dir), src);
    assert.match(run.detail, /\.gitleaksignore has 2 entries; gitleaks honours this file/);
    assert.match(run.detail, /possible suppressions, review by hand: .*c\.py:generic-api-key:1/);
    assert.doesNotMatch(run.detail, /ignored: an empty ignore file/);
    assert.match(run.detail, /gitleaks:allow.*c\.py/);
  } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    rm(dir); rm(bin);
  }
});

// Real gitleaks: local binary, else the docker image if already pulled (never pulled here).
const GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks:latest";
const REAL_GITLEAKS = onPath("gitleaks") ? "local"
  : (onPath("docker") && spawnSync("docker", ["image", "inspect", GITLEAKS_IMAGE], { stdio: "ignore", timeout: 20_000 }).status === 0 ? "docker" : null);

function dockerGitleaksWrapper(dir) {
  // Runs the image with the same host paths mounted at the same container paths.
  const file = path.join(dir, "gitleaks");
  fs.writeFileSync(file, `#!${process.execPath}
const { spawnSync } = require("child_process");
const fs = require("fs"); const path = require("path");
const IMG = ${JSON.stringify(GITLEAKS_IMAGE)};
const a = process.argv.slice(2);
const base = ["run", "--rm", "--network", "none", "-u", process.getuid() + ":" + process.getgid()];
if (a[0] === "version") process.exit(spawnSync("docker", [...base, IMG, "version"], { stdio: "inherit" }).status);
const val = (f) => a[a.indexOf(f) + 1];
const src = val("--source");
const real = fs.realpathSync(src);
const tmp = path.dirname(src.replace(/\\/+$/, ""));
const cfg = path.dirname(val("--config"));
const v = [[real, "ro"], [tmp, "rw"], [cfg, "ro"]].flatMap(([p, m]) => ["-v", p + ":" + p + ":" + m]);
process.exit(spawnSync("docker", [...base, ...v, IMG, ...a], { stdio: "inherit" }).status);
`, { mode: 0o755 });
  return file;
}

test("real gitleaks: hostile .gitleaksignore keyed to the real path does not hide the key", {
  skip: REAL_GITLEAKS ? false : "no gitleaks binary and no local gitleaks docker image", timeout: 120_000,
}, async () => {
  const dir = tmp("repo-");
  const bin = tmp("bin-");
  try {
    fs.copyFileSync(path.join(fx("py_fastapi_app"), "app", "config.py"), path.join(dir, "config.py"));
    const real = fs.realpathSync(dir);
    fs.writeFileSync(path.join(dir, ".gitleaksignore"),
      `${real}/config.py:aws-access-token:4\n${dir}/config.py:aws-access-token:4\nconfig.py:aws-access-token:4\n`);
    const cmd = REAL_GITLEAKS === "local" ? undefined : dockerGitleaksWrapper(bin);
    const { run, evidence } = await gitleaks.run({ root: dir, timeoutMs: 100_000, runner: cmd ? { cmd } : undefined });
    assert.equal(run.status, "ok", run.detail);
    assert.ok(evidence.some((e) => e.ruleId === "aws-access-token" && e.location.path === "config.py" && e.location.startLine === 4),
      JSON.stringify(evidence));
    assert.ok(!JSON.stringify(evidence).includes(FAKE_KEY));
    assert.match(run.detail, /\.gitleaksignore has 3 entries/);
    assert.match(run.detail, /possible suppressions, review by hand/);
  } finally { rm(dir); rm(bin); }
});

test("fallback secret scrub when gitleaks is missing", { skip: NO_AST_GREP }, async () => {
  const dir = tmp();
  const work = tmp("work-");
  const KEY = "AKIAABCDEFGHIJKLMNOP";
  try {
    fs.writeFileSync(path.join(dir, "app.py"), `import logging\nlogger = logging.getLogger()\ndef f(user):\n    logger.info(f"key=${KEY} {user.email}")\n`);
    const noLeaks = { ...gitleaks, available: async () => ({ ok: false, detail: "gitleaks not found" }) };
    const { runs, evidence } = await runScanners({
      root: dir, profile: PROFILE(dir), work, allowBuild: false, offline: true, scanners: [astgrep, noLeaks],
    });
    assert.ok(evidence.some((e) => e.ruleId === "pii-log"), JSON.stringify(evidence));
    assert.ok(!JSON.stringify(evidence).includes(KEY));
    assert.match(runs.find((r) => r.name === "gitleaks").detail, /fallback secret-pattern scrub/);
  } finally { rm(dir); rm(work); }
});

// ---------- orchestration failure modes ----------

test("missing binary reports missing", async () => {
  const work = tmp("work-");
  try {
    await withPath("", async () => {
      const { runs } = await runScanners({
        root: fx("py_fastapi_app"), profile: PROFILE(fx("py_fastapi_app")), work, allowBuild: false, offline: true,
      });
      assert.equal(runs.length, SCANNERS.length);
      for (const name of ["ast-grep", "semgrep", "gitleaks"]) {
        assert.equal(runs.find((r) => r.name === name).status, "missing", name);
      }
      for (const r of runs) assert.deepEqual(validateScannerRun(r), []);
    });
  } finally { rm(work); }
});

test("runTool reports notFound and timeout", async () => {
  const nf = await runTool({ cmd: "definitely-not-a-binary-xyz", args: [], cwd: os.tmpdir(), timeoutMs: 5_000 });
  assert.equal(nf.notFound, true);
  const t0 = Date.now();
  const to = await runTool({ cmd: process.execPath, args: ["-e", "setTimeout(() => {}, 30000)"], cwd: os.tmpdir(), timeoutMs: 1_000 });
  assert.equal(to.timedOut, true);
  assert.ok(Date.now() - t0 < 10_000);
  const ok = await runTool({ cmd: process.execPath, args: ["-e", "process.stdout.write('hi'); process.exit(3)"], cwd: os.tmpdir(), timeoutMs: 5_000 });
  assert.deepEqual([ok.code, ok.stdout, ok.timedOut, ok.notFound], [3, "hi", false, false]);
});

test("timeout reports timeout", async () => {
  const work = tmp("work-");
  try {
    const sleeper = fakeScanner("sleeper", async ({ timeoutMs }) => {
      const r = await runTool({ cmd: process.execPath, args: ["-e", "setTimeout(() => {}, 30000)"], cwd: work, timeoutMs });
      return { run: { name: "sleeper", version: null, status: r.timedOut ? "timeout" : "ok", detail: "", evidenceCount: 0, consent: "not_needed" }, evidence: [] };
    });
    const hang = fakeScanner("hang", () => new Promise(() => {}));
    const t0 = Date.now();
    const { runs } = await runScanners({
      root: fx("py_fastapi_app"), profile: PROFILE(fx("py_fastapi_app")), work, allowBuild: false, offline: true,
      timeoutMs: 1_000, scanners: [sleeper, hang],
    });
    assert.ok(Date.now() - t0 < 20_000);
    assert.equal(runs.find((r) => r.name === "sleeper").status, "timeout");
    assert.equal(runs.find((r) => r.name === "hang").status, "timeout");
  } finally { rm(work); }
});

test("garbage output reports failed", async () => {
  const work = tmp("work-");
  try {
    const { run } = await astgrep.run({
      root: fx("py_fastapi_app"), work, timeoutMs: 5_000, offline: true,
      exec: fakeExec({ code: 0, stdout: "this is not json\n<html>\n" }),
    });
    assert.equal(run.status, "failed");
    const crash = fakeScanner("crash", async () => { throw new Error("boom"); });
    const { runs } = await runScanners({
      root: fx("py_fastapi_app"), profile: PROFILE(fx("py_fastapi_app")), work, allowBuild: false, offline: true,
      scanners: [crash],
    });
    assert.equal(runs[0].status, "failed");
    assert.match(runs[0].detail, /boom/);
  } finally { rm(work); }
});

test("build tools skipped without flag", async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    fs.mkdirSync(path.join(dir, "node_modules", ".bin"), { recursive: true });
    fs.writeFileSync(path.join(dir, "node_modules", ".bin", "eslint"), "#!/bin/sh\necho should-not-run\n", { mode: 0o755 });
    fs.writeFileSync(path.join(dir, "Cargo.toml"), "[package]\nname = \"x\"\nversion = \"0.1.0\"\n");
    const profile = PROFILE(dir, { linesByLanguage: { rust: 1, typescript: 1 } });
    const { runs } = await runScanners({ root: dir, profile, work, allowBuild: false, offline: true, scanners: [eslint, clippy] });
    for (const name of ["eslint", "clippy"]) {
      const r = runs.find((x) => x.name === name);
      assert.equal(r.status, "skipped", name);
      assert.equal(r.consent, "declined", name);
      assert.match(r.detail, /--allow-build/);
    }
  } finally { rm(dir); rm(work); }
});

test("build tools record user approval when allowed", async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    fs.mkdirSync(path.join(dir, "node_modules", ".bin"), { recursive: true });
    // A fake eslint that prints a valid empty JSON report.
    const envFile = path.join(work, "env.json");
    fs.writeFileSync(path.join(dir, "node_modules", ".bin", "eslint"),
      `#!${process.execPath}\nrequire("fs").writeFileSync(${JSON.stringify(envFile)}, JSON.stringify(Object.keys(process.env)));\n` +
      `if (process.argv.includes("--version")) console.log("v9.0.0"); else console.log("[]");\n`, { mode: 0o755 });
    const profile = PROFILE(dir, { linesByLanguage: { typescript: 1 } });
    const saved = { AWS_SECRET_ACCESS_KEY: process.env.AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN: process.env.GITHUB_TOKEN, NODE_OPTIONS: process.env.NODE_OPTIONS };
    process.env.AWS_SECRET_ACCESS_KEY = "not-a-real-secret";
    process.env.GITHUB_TOKEN = "not-a-real-token";
    process.env.NODE_OPTIONS = "--no-warnings";
    let runs;
    try {
      ({ runs } = await runScanners({ root: dir, profile, work, allowBuild: true, offline: true, scanners: [eslint] }));
    } finally {
      for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    }
    assert.equal(runs[0].status, "ok", runs[0].detail);
    assert.equal(runs[0].consent, "user_approved");
    assert.match(runs[0].detail, /eslint config/);
    // M11: the consent record says the repo's own eslint binary may be any program.
    assert.match(runs[0].detail, /node_modules\/\.bin\/eslint \(which may be any program/);
    assert.match(eslint.installHint, /which may be any program/);
    const keys = JSON.parse(fs.readFileSync(envFile, "utf8"));
    for (const k of ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NODE_OPTIONS"]) assert.ok(!keys.includes(k), k);
    assert.ok(keys.includes("PATH"));
  } finally { rm(dir); rm(work); }
});

const HAVE_CLIPPY = onPath("cargo") && spawnSync("cargo", ["clippy", "--version"], { encoding: "utf8" }).status === 0;

test("clippy runs out of the repo with locked lockfile", async () => {
  const work = tmp("work-");
  try {
    const calls = [];
    const exec = async (opts) => {
      calls.push(opts);
      if (opts.args.includes("--version")) return { code: 0, stdout: "clippy 0.1.80 (abc 2024-07-21)\n", stderr: "", timedOut: false, notFound: false };
      const msg = {
        reason: "compiler-message",
        message: { code: { code: "clippy::mem_forget" }, level: "warning", message: "usage of mem::forget",
          spans: [{ is_primary: true, file_name: "src/main.rs", line_start: 6, line_end: 6, text: [{ text: "std::mem::forget(x);" }] }] },
      };
      const other = { ...msg, message: { ...msg.message, code: { code: "clippy::needless_return" } } };
      return { code: 0, stdout: ["Compiling x", JSON.stringify(msg), JSON.stringify(other)].join("\n"), stderr: "", timedOut: false, notFound: false };
    };
    const { run, evidence } = await clippy.run({ root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true, exec, runner: { cmd: "cargo" } });
    assert.equal(run.status, "ok", run.detail);
    assert.equal(run.consent, "user_approved");
    const main = calls.find((c) => c.args.includes("--message-format=json"));
    assert.ok(main.args.includes("--locked"));
    assert.equal(main.env.CARGO_TARGET_DIR, path.join(work, "cargo-target"));
    assert.equal(main.cwd, fx("rust_axum_app"));
    assert.equal(main.inheritEnv, false);
    assert.ok(!Object.keys(main.env).some((k) => /^(AWS_|GITHUB_TOKEN|NPM_TOKEN|NODE_OPTIONS)/.test(k)));
    assert.match(run.detail, /\.cargo\/config\.toml/);
    assert.deepEqual(evidence.map((e) => [e.ruleId, e.location.path, e.location.startLine]), [["clippy::mem_forget", "src/main.rs", 6]]);
    for (const e of evidence) assert.deepEqual(validateEvidence(e), []);

    // A build error with compiler messages is still a result; with none it is a failure.
    const partial = await clippy.run({ root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true, runner: { cmd: "cargo" },
      exec: async (o) => (o.args.includes("--version") ? exec(o) : { ...(await exec(o)), code: 101 }) });
    assert.equal(partial.run.status, "ok");
    assert.match(partial.run.detail, /exited with 101/);
    assert.equal(partial.evidence.length, 1);
    const broken = await clippy.run({ root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true, runner: { cmd: "cargo" },
      exec: async (o) => (o.args.includes("--version") ? exec(o) : { code: 101, stdout: "", stderr: "error: could not compile", timedOut: false, notFound: false }) });
    assert.equal(broken.run.status, "failed");
    const onlyErrors = await clippy.run({ root: fx("rust_axum_app"), work, timeoutMs: 5_000, offline: true, runner: { cmd: "cargo" },
      exec: async (o) => (o.args.includes("--version") ? exec(o) : {
        code: 101, timedOut: false, notFound: false, stderr: "error: could not compile",
        stdout: JSON.stringify({ reason: "compiler-message", message: { level: "error", message: "E0425", code: { code: "E0425" }, spans: [] } }),
      }) });
    assert.equal(onlyErrors.run.status, "failed");
    assert.match(onlyErrors.run.detail, /1 build errors and no lints/);
  } finally { rm(work); }
});

test("clippy writes no target in repo", { skip: HAVE_CLIPPY ? false : "cargo clippy not installed", timeout: 600_000 }, async () => {
  const dir = tmp();
  const work = tmp("work-");
  try {
    fs.cpSync(fx("rust_axum_app"), dir, { recursive: true });
    const before = hashTree(dir);
    const profile = PROFILE(dir, { linesByLanguage: { rust: 10 } });
    const { runs } = await runScanners({ root: dir, profile, work, allowBuild: true, offline: true, timeoutMs: 300_000, scanners: [clippy] });
    assert.equal(runs[0].consent, "user_approved");
    assert.ok(["ok", "failed", "missing"].includes(runs[0].status), runs[0].status);
    assert.ok(!fs.existsSync(path.join(dir, "target")));
    assert.deepEqual(hashTree(dir), before);
  } finally { rm(dir); rm(work); }
});

// ---------- end to end ----------

test("ast-grep rules on fixture", { skip: NO_AST_GREP }, async () => {
  const work = tmp("work-");
  try {
    const root = fx("py_fastapi_app");
    const { runs, evidence } = await runScanners({
      root, profile: PROFILE(root), work, allowBuild: false, offline: true, scanners: [astgrep],
    });
    assert.equal(runs[0].status, "ok", runs[0].detail);
    assert.equal(runs[0].evidenceCount, evidence.length);
    const ids = new Set(evidence.map((e) => e.ruleId));
    for (const c of ["pii-field", "pii-log", "weak-hash", "no-erasure-endpoint"]) assert.ok(ids.has(c), c);
    assert.ok(!ids.has("delete-route"));
    for (const e of evidence) assert.deepEqual(validateEvidence(e), []);
    assert.equal(new Set(evidence.map((e) => e.id)).size, evidence.length);

    const ts = await runScanners({ root: fx("ts_express_app"), profile: PROFILE(fx("ts_express_app"), { linesByLanguage: { typescript: 1 } }), work, allowBuild: false, offline: true, scanners: [astgrep] });
    assert.ok(ts.evidence.some((e) => e.ruleId === "sql-concat" && e.location.path === "src/server.ts"));
    const rs = await runScanners({ root: fx("rust_axum_app"), profile: PROFILE(fx("rust_axum_app"), { linesByLanguage: { rust: 1 } }), work, allowBuild: false, offline: true, scanners: [astgrep] });
    assert.equal(rs.runs[0].status, "ok");
    assert.ok(rs.evidence.some((e) => e.ruleId === "sql-concat" && e.confidence === "low"));
    assert.ok(!rs.evidence.some((e) => e.ruleId === "no-erasure-endpoint"));
  } finally { rm(work); }
});

test("default scan is read only", { skip: NO_AST_GREP, timeout: 600_000 }, () => {
  for (const name of ["py_fastapi_app", "ts_express_app", "rust_axum_app", "react_fastapi_mono"]) {
    const root = fx(name);
    const before = hashTree(root);
    const out = tmp("out-");
    try {
      const r = spawnSync(process.execPath, [scanScript, root, "--out", out], { encoding: "utf8", timeout: 300_000 });
      assert.equal(r.status, 0, `${name}: ${r.stderr}`);
      assert.deepEqual(hashTree(root), before, name);
    } finally { rm(out); }
  }
});

test("removeStaleFindings removes only findings.F.json files", () => {
  const work = tmp("work-");
  try {
    for (const f of ["findings.gdpr.json", "findings.soc2.json", "judgments.gdpr.json", "evidence.json", "findings.txt"]) {
      fs.writeFileSync(path.join(work, f), "{}");
    }
    fs.mkdirSync(path.join(work, "findings.dir.json"));
    assert.deepEqual(removeStaleFindings(work), ["findings.gdpr.json", "findings.soc2.json"]);
    assert.deepEqual(fs.readdirSync(work).sort(), ["evidence.json", "findings.dir.json", "findings.txt", "judgments.gdpr.json"]);
  } finally { rm(work); }
});

test("scan writes valid profile, evidence and runs", { skip: NO_AST_GREP }, () => {
  const out = tmp("out-");
  try {
    // findings from an earlier scan are removed; the agent's judgments stay
    fs.mkdirSync(path.join(out, ".work"));
    fs.writeFileSync(path.join(out, ".work", "findings.dpdp.json"), "[]");
    fs.writeFileSync(path.join(out, ".work", "judgments.dpdp.json"), "{}");
    const r = spawnSync(process.execPath, [scanScript, fx("py_fastapi_app"), "--out", out, "--offline"], { encoding: "utf8", timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    const read = (f) => JSON.parse(fs.readFileSync(path.join(out, ".work", f), "utf8"));
    assert.deepEqual(validateProfile(read("profile.json")), []);
    const evidence = read("evidence.json");
    const runs = read("runs.json");
    assert.ok(Array.isArray(evidence) && evidence.length > 0);
    for (const e of evidence) assert.deepEqual(validateEvidence(e), []);
    assert.equal(runs.length, SCANNERS.length);
    for (const x of runs) assert.deepEqual(validateScannerRun(x), []);
    assert.equal(runs.find((x) => x.name === "ast-grep").status, "ok");
    assert.match(r.stdout, /ast-grep/);
    assert.ok(!fs.existsSync(path.join(out, ".work", "findings.dpdp.json")));
    assert.ok(fs.existsSync(path.join(out, ".work", "judgments.dpdp.json")));
    assert.match(r.stdout, /Removed findings from the earlier scan: findings\.dpdp\.json/);
  } finally { rm(out); }
});

// ---------- CLI ----------

test("cli usage errors exit 2", () => {
  const run = (args) => spawnSync(process.execPath, [scanScript, ...args], { encoding: "utf8" });
  assert.equal(run([]).status, 2);
  assert.equal(run([fx("py_fastapi_app")]).status, 2); // no --out
  assert.equal(run(["/definitely/not/here", "--out", os.tmpdir()]).status, 2);
  assert.equal(run([fx("py_fastapi_app"), "--out", os.tmpdir(), "--bogus"]).status, 2);
  const off = run(["--repo", "https://example.invalid/x.git", "--out", os.tmpdir(), "--offline"]);
  assert.equal(off.status, 2);
  assert.match(off.stderr, /offline/);
  const ext = run(["--repo", "ext::sh -c touch% /tmp/pwned", "--out", os.tmpdir()]);
  assert.equal(ext.status, 2);
});

test("cli --list prints every scanner", () => {
  const r = spawnSync(process.execPath, [scanScript, "--list"], { encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  for (const s of SCANNERS) assert.match(r.stdout, new RegExp(s.name));
  assert.match(r.stdout, /needs-consent/);
});

test("cli --repo clones a local repository", { skip: NO_AST_GREP }, () => {
  const src = tmp("src-");
  const out = tmp("out-");
  try {
    fs.writeFileSync(path.join(src, "a.py"), "import hashlib\nhashlib.md5(b'x')\n");
    const git = (...a) => execFileSync("git", ["-C", src, "-c", "user.email=t@t", "-c", "user.name=t", ...a], { stdio: "ignore" });
    git("init", "-q");
    git("add", ".");
    git("commit", "-q", "-m", "init");
    const r = spawnSync(process.execPath, [scanScript, "--repo", `file://${src}`, "--out", out], { encoding: "utf8", timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    const profile = JSON.parse(fs.readFileSync(path.join(out, ".work", "profile.json"), "utf8"));
    assert.equal(profile.root, path.join(path.resolve(out), ".work", "repo"));
    const evidence = JSON.parse(fs.readFileSync(path.join(out, ".work", "evidence.json"), "utf8"));
    assert.ok(evidence.some((e) => e.ruleId === "weak-hash" && e.location.path === "a.py"));
  } finally { rm(src); rm(out); }
});

test("relative path helper keeps root files named ..foo", () => {
  assert.equal(toRelPath("/repo", "/repo/..foo"), "..foo");
  assert.equal(toRelPath("/repo", "/repo/../x"), null);
  assert.equal(toRelPath("/repo", "/other/x"), null);
});

test("terminal output has no control characters", { skip: NO_AST_GREP }, () => {
  const parent = tmp();
  const out = tmp("out-");
  try {
    const dir = path.join(parent, "evil\x1b[31mred\x07");
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, "a.py"), "x = 1\n");
    const r = spawnSync(process.execPath, [scanScript, dir, "--out", out, "--offline"], { encoding: "utf8", timeout: 300_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /evil\[31mred/);
    assert.ok(!/[\x00-\x08\x0b-\x1f\x7f]/.test(r.stdout + r.stderr));
  } finally { rm(parent); rm(out); }
});

test("scanMain is exported for in-process use", () => {
  assert.equal(typeof scanMain, "function");
});

test("gitleaks exit 1 without a report keeps the stderr tail in the detail", async () => {
  const dir = tmp();
  try {
    fs.writeFileSync(path.join(dir, "a.py"), "x = 1\n");
    const exec = async ({ args }) => args[0] === "version"
      ? { code: 0, stdout: "8.28.0\n", stderr: "" }
      : { code: 1, stdout: "", stderr: "FTL failed to load config: unsupported key\n" };
    const { run } = await gitleaks.run({ root: dir, exec, runner: { cmd: "/bin/false" } });
    assert.equal(run.status, "failed");
    assert.match(run.detail, /report unreadable/);
    assert.match(run.detail, /gitleaks stderr: .*failed to load config/);
    assert.equal(run.version, "8.28.0");
  } finally { rm(dir); }
});

// ---------- tracker context, end to end ----------

test("ccpa tracker-without-gpc finding lists the tracker SDK as context in the report", { skip: NO_AST_GREP, timeout: 600_000 }, async () => {
  const out = tmp("out-");
  try {
    const root = fx("ts_express_app");
    const run = (script, args) => {
      const r = spawnSync(process.execPath, [path.join(repoRoot, "skills", "compliance-auditor", "scripts", script), ...args], { encoding: "utf8", timeout: 300_000 });
      assert.equal(r.status, 0, `${script}: ${r.stderr}`);
    };
    run("scan.mjs", [root, "--out", out, "--offline"]);
    run("assess.mjs", ["--framework", "ccpa", "--root", root, "--out", out]);
    run("report.mjs", ["--framework", "ccpa", "--out", out]);

    const work = path.join(out, ".work");
    const evidence = JSON.parse(fs.readFileSync(path.join(work, "evidence.json"), "utf8"));
    const tracker = evidence.find((e) => e.ruleId === "tracker-sdk" && e.location.path === "src/analytics.ts");
    assert.ok(tracker, "tracker-sdk evidence in src/analytics.ts");
    assert.ok(!evidence.some((e) => e.ruleId === "gpc-signal"));

    const findings = JSON.parse(fs.readFileSync(path.join(work, "findings.ccpa.json"), "utf8"));
    const finding = findings.find((f) => f.id.endsWith("-rule-tracker-without-gpc"));
    assert.ok(finding, "tracker-without-gpc finding");
    const ctx = finding.evidence.filter((e) => e.role === "context");
    assert.deepEqual(ctx.map((e) => `${e.path}:${e.startLine}`), [`${tracker.location.path}:${tracker.location.startLine}`]);
    assert.ok(finding.evidenceIds.includes(tracker.id), "context evidence links to the tracker-sdk item");

    const html = fs.readFileSync(path.join(out, "ccpa-cpra-report.html"), "utf8");
    const data = JSON.parse(html.match(/<script type="application\/json"[^>]*>([\s\S]*?)<\/script>/)[1]);
    const f = data.findings.find((x) => x.id === finding.id);
    assert.equal(f.context_heading, "Trackers found (not violations)");
    assert.ok(html.includes("Trackers found (not violations)"));
  } finally { rm(out); }
});

// ---------- python tracker, end to end ----------

test("python tracker import infers tracker-without-gpc unless Sec-GPC is read", { skip: NO_AST_GREP }, async () => {
  const scan = async (src) => {
    const dir = tmp();
    const work = tmp("work-");
    try {
      fs.writeFileSync(path.join(dir, "app.py"), src);
      const { evidence } = await runScanners({
        root: dir, profile: PROFILE(dir), work, allowBuild: false, offline: true, scanners: [astgrep],
      });
      return evidence;
    } finally { rm(dir); rm(work); }
  };
  const tracked = await scan("import posthog\n\ndef track(user):\n    posthog.capture(user.id, 'seen')\n");
  assert.ok(tracked.some((e) => e.ruleId === "tracker-sdk"), JSON.stringify(tracked));
  assert.ok(tracked.some((e) => e.ruleId === "tracker-without-gpc"));
  const honored = await scan("import posthog\n\ndef track(request, user):\n    if request.headers.get('Sec-GPC') == '1':\n        return\n    posthog.capture(user.id, 'seen')\n");
  assert.ok(honored.some((e) => e.ruleId === "tracker-sdk"));
  assert.ok(honored.some((e) => e.ruleId === "gpc-signal"));
  assert.ok(!honored.some((e) => e.ruleId === "tracker-without-gpc"));
});

// ---------- AI SDK without disclosure, end to end ----------

test("openai import infers ai-without-disclosure unless an AI disclosure string exists", { skip: NO_AST_GREP }, async () => {
  const scan = async (files) => {
    const dir = tmp();
    const work = tmp("work-");
    try {
      for (const [name, src] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), src);
      const { evidence } = await runScanners({
        root: dir, profile: PROFILE(dir), work, allowBuild: false, offline: true, scanners: [astgrep],
      });
      return evidence;
    } finally { rm(dir); rm(work); }
  };
  const app = "from openai import OpenAI\n\nclient = OpenAI()\n\ndef answer(q):\n    return client.responses.create(model='m', input=q).output_text\n";
  const bare = await scan({ "app.py": app });
  const sdk = bare.find((e) => e.ruleId === "ai-sdk");
  assert.ok(sdk, JSON.stringify(bare));
  assert.equal(sdk.category, "ai_systems");
  assert.equal(sdk.severity, "info");
  assert.equal(sdk.location.path, "app.py");
  const inferred = bare.find((e) => e.ruleId === "ai-without-disclosure");
  assert.ok(inferred, "ai-without-disclosure inference");
  assert.match(inferred.message, /AI SDKs: app\.py:1$/);

  const disclosed = await scan({ "app.py": app, "ui.py": "BANNER = 'You are chatting with an AI assistant.'\n" });
  assert.ok(disclosed.some((e) => e.ruleId === "ai-sdk"));
  assert.ok(disclosed.some((e) => e.ruleId === "ai-disclosure" && e.location.path === "ui.py"));
  assert.ok(!disclosed.some((e) => e.ruleId === "ai-without-disclosure"));
});
