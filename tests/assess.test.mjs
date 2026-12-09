import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { STATUS, CONFIDENCE, validateFinding } from "../skills/compliance-auditor/scripts/lib/schema.mjs";
import {
  validateJudgments, JUDGMENT_KEYS, JUDGMENT_REQUIRED, JUDGMENTS_FILE_REQUIRED, MAX_RATIONALE,
} from "../skills/compliance-auditor/scripts/lib/judgments.mjs";
import { assess } from "../skills/compliance-auditor/scripts/assess.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL = path.join(HERE, "..", "skills", "compliance-auditor");
const ASSESS = path.join(SKILL, "scripts", "assess.mjs");
const SCHEMA = path.join(SKILL, "references", "judgments.schema.json");

const catalog = loadCatalog("gdpr");

function tmpRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ca-assess-"));
  fs.mkdirSync(path.join(root, "app"));
  fs.writeFileSync(path.join(root, "app", "security.py"),
    ["import hashlib", "", "def hash_password(p):", "    return hashlib.md5(p.encode()).hexdigest()", ""].join("\n"));
  fs.writeFileSync(path.join(root, "app", "users.py"),
    Array.from({ length: 20 }, (_, i) => `line ${i + 1}`).join("\n") + "\n");
  return root;
}

const md5 = {
  id: "EV-md5aaaaaa", tool: "ast-grep", ruleId: "weak-hash", category: "crypto",
  location: { path: "app/security.py", startLine: 4, endLine: 4 },
  message: "MD5 used to hash a password", snippet: "    return hashlib.md5(p.encode()).hexdigest()",
  severity: "high", confidence: "high", provenance: "scanner",
};
const noErasure = {
  id: "EV-noerase00", tool: "ast-grep", ruleId: "no-erasure-endpoint", category: "data_subject_rights",
  location: null,
  message: "No DELETE route for a user/account resource among 2 HTTP routes found, while PII fields exist. Routes: app/users.py:3 GET /users; app/users.py:7 POST /users",
  snippet: null, severity: "medium", confidence: "medium", provenance: "scanner",
};
const okRun = (name) => ({ name, version: "1", status: "ok", detail: "", evidenceCount: 0, consent: "not_needed" });
const RUNS = ["ast-grep", "gitleaks", "npm-audit", "eslint"].map(okRun);

function judgment(over = {}) {
  return {
    controlId: "GDPR-25", status: "pass", locations: [{ path: "app/users.py", startLine: 2, endLine: 3 }],
    evidenceIds: [], rationale: "Response models omit sensitive fields.", confidence: "medium",
    missingOrgEvidence: [], ...over,
  };
}
const file = (judgments, over = {}) => ({ framework: "gdpr", assessor: "test-agent", judgments, ...over });

const byControl = (findings, id) => findings.filter((f) => f.controlId === id);
const RANK = { fail: 4, partial: 3, unknown: 2, pass: 1, not_applicable: 0 };
const controlStatus = (findings, id) =>
  byControl(findings, id).map((f) => f.status).reduce((w, s) => (w === null || RANK[s] > RANK[w] ? s : w), null);

function run(root, judgments, { evidence = [md5], runs = RUNS } = {}) {
  return assess({ catalog, scan: { evidence, runs }, judgments, root });
}

// ---- validation ----

test("rejects nonexistent path", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ locations: [{ path: "app/nope.py", startLine: 1, endLine: 1 }] })]), catalog, root, []);
  assert.ok(errs.some((e) => /judgments\[0\]\.locations\[0\]/.test(e) && /app\/nope\.py/.test(e) && /does not exist/.test(e)), errs.join("\n"));
});

test("rejects absolute and parent paths", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ locations: [
    { path: "/etc/passwd", startLine: 1, endLine: 1 },
    { path: "../../etc/passwd", startLine: 1, endLine: 1 },
  ] })]), catalog, root, []);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /absolute/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]/.test(e) && /\.\./.test(e)), errs.join("\n"));
});

test("rejects line beyond eof", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ locations: [{ path: "app/users.py", startLine: 19, endLine: 9999 }] })]), catalog, root, []);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /9999/.test(e) && /20 lines/.test(e)), errs.join("\n"));
  const ok = validateJudgments(file([judgment({ locations: [{ path: "app/users.py", startLine: 20, endLine: 20 }] })]), catalog, root, []);
  assert.deepEqual(ok, []);
});

test("rejects symlink escaping root", () => {
  const root = tmpRepo();
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ca-outside-"));
  fs.writeFileSync(path.join(outside, "secret.txt"), "a\nb\nc\n");
  fs.symlinkSync(path.join(outside, "secret.txt"), path.join(root, "link.txt"));
  fs.symlinkSync(outside, path.join(root, "linkdir"));
  const errs = validateJudgments(file([judgment({ locations: [
    { path: "link.txt", startLine: 1, endLine: 1 },
    { path: "linkdir/secret.txt", startLine: 1, endLine: 1 },
  ] })]), catalog, root, []);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /outside the repository/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]/.test(e) && /outside the repository/.test(e)), errs.join("\n"));
});

test("rejects unknown control and lists valid ids", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ controlId: "GDPR-99" })]), catalog, root, []);
  const e = errs.find((x) => /GDPR-99/.test(x));
  assert.ok(e, errs.join("\n"));
  for (const c of catalog.controls) assert.ok(e.includes(c.id), `lists ${c.id}: ${e}`);
});

test("rejects unknown evidence id", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ evidenceIds: [md5.id, "EV-made-up"] })]), catalog, root, [md5]);
  assert.equal(errs.length, 1, errs.join("\n"));
  assert.match(errs[0], /evidenceIds\[1\].*EV-made-up/);
});

test("rejects unknown keys, bad enums, duplicates and framework mismatch", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([
    judgment({ status: "compliant", confidence: "certain", extra: 1 }),
    judgment(),
  ], { framework: "soc2", note: "x" }), catalog, root, []);
  const has = (re) => assert.ok(errs.some((e) => re.test(e)), `${re}\n${errs.join("\n")}`);
  has(/\$\.note is an unknown key/);
  has(/\$\.framework.*soc2.*gdpr/);
  has(/judgments\[0\]\.extra is an unknown key/);
  has(/judgments\[0\]\.status must be one of pass \| fail/);
  has(/judgments\[0\]\.confidence must be one of high/);
  has(/judgments\[1\]\.controlId "GDPR-25" is duplicated/);
});

test("rejects oversized rationale", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ rationale: "x".repeat(MAX_RATIONALE + 1) })]), catalog, root, []);
  assert.ok(errs.some((e) => /rationale/.test(e) && new RegExp(String(MAX_RATIONALE)).test(e)), errs.join("\n"));
});

// ---- rules engine ----

test("pass without evidence becomes unknown", () => {
  const root = tmpRepo();
  const f = run(root, file([judgment({ locations: [], evidenceIds: [] })]));
  const [g] = byControl(f, "GDPR-25");
  assert.equal(g.status, "unknown");
  assert.match(g.explanation, /no cited file/i);
});

test("org evidence control capped at partial", () => {
  const root = tmpRepo();
  const f = run(root, file([judgment({ controlId: "GDPR-30" })]));
  assert.equal(controlStatus(f, "GDPR-30"), "partial");
  assert.ok(byControl(f, "GDPR-30")[0].missingOrgEvidence.length > 0);
});

test("scanner fail not overridden by agent pass", () => {
  const root = tmpRepo();
  const f = run(root, file([judgment({ controlId: "GDPR-32", evidenceIds: [md5.id] })]));
  const fails = byControl(f, "GDPR-32").filter((x) => x.status === "fail");
  assert.equal(fails.length, 1);
  assert.deepEqual(fails[0].evidenceIds, [md5.id]);
  assert.deepEqual(fails[0].evidence, [md5.location]);
  assert.equal(fails[0].provenance, "scanner");
  assert.equal(controlStatus(f, "GDPR-32"), "fail");
});

test("scanner rule aggregates evidence of one check into one finding", () => {
  const root = tmpRepo();
  const md5b = { ...md5, id: "EV-md5bbbbbb", location: { path: "app/users.py", startLine: 5, endLine: 5 } };
  const f = run(root, null, { evidence: [md5, md5b] });
  const hits = byControl(f, "GDPR-32").filter((x) => x.provenance === "scanner");
  assert.equal(hits.length, 1);
  assert.deepEqual(hits[0].evidenceIds, [md5.id, md5b.id]);
  assert.ok(hits[0].title.length > 0);
});

test("unassessed control is unknown", () => {
  const root = tmpRepo();
  const f = run(root, null, { evidence: [] });
  for (const c of catalog.controls) {
    const list = byControl(f, c.id);
    assert.equal(list.length, 1, c.id);
    assert.equal(list[0].status, "unknown");
    assert.match(list[0].recommendation, /needs review/i);
  }
});

test("skipped scanner makes dependent control unknown", () => {
  const root = tmpRepo();
  const runs = [okRun("ast-grep"), okRun("gitleaks"), okRun("npm-audit"),
    { name: "eslint", version: null, status: "skipped", detail: "needs consent", evidenceCount: 0, consent: "declined" }];
  // Judgment with no cited evidence: the skipped scanner leaves the control unknown.
  const weak = run(root, file([judgment({ controlId: "GDPR-32", status: "partial", locations: [] })]), { evidence: [], runs });
  assert.equal(controlStatus(weak, "GDPR-32"), "unknown");
  assert.match(byControl(weak, "GDPR-32")[0].explanation, /eslint/);
  // With cited file:line evidence the agent's judgment stands.
  const cited = run(root, file([judgment({ controlId: "GDPR-32", status: "partial" })]), { evidence: [], runs });
  assert.equal(controlStatus(cited, "GDPR-32"), "partial");
  // A scanner skipped as not applicable is not a gap.
  const na = runs.map((r) => (r.name === "eslint" ? { ...r, consent: "not_needed", detail: "not applicable to this project" } : r));
  const fine = run(root, file([judgment({ controlId: "GDPR-32", status: "partial", locations: [] })]), { evidence: [], runs: na });
  assert.equal(controlStatus(fine, "GDPR-32"), "partial");
});

test("gdpr-17 is partial on no-erasure evidence (a manual erasure process may exist outside the code)", () => {
  const root = tmpRepo();
  const f = run(root, null, { evidence: [noErasure] });
  const list = byControl(f, "GDPR-17");
  assert.equal(list.length, 1);
  assert.equal(list[0].status, "partial");
  assert.equal(list[0].severity, "high");
  assert.equal(list[0].confidence, "medium");
  assert.match(list[0].explanation, /GET \/users/);
  assert.match(list[0].explanation, /POST \/users/);
});

test("gdpr-17 unknown without route inventory", () => {
  const root = tmpRepo();
  const f = run(root, null, { evidence: [] });
  assert.equal(controlStatus(f, "GDPR-17"), "unknown");
  // An unsupported agent pass does not turn it into pass either.
  const g = run(root, file([judgment({ controlId: "GDPR-17", locations: [] })]), { evidence: [] });
  assert.equal(controlStatus(g, "GDPR-17"), "unknown");
});

test("overridable rule replaced only by a judgment citing file:line", () => {
  const root = tmpRepo();
  const cited = run(root, file([judgment({ controlId: "GDPR-17", locations: [{ path: "app/users.py", startLine: 10, endLine: 12 }] })]), { evidence: [noErasure] });
  assert.deepEqual(byControl(cited, "GDPR-17").map((x) => x.status), ["pass"]);
  const uncited = run(root, file([judgment({ controlId: "GDPR-17", locations: [] })]), { evidence: [noErasure] });
  assert.equal(controlStatus(uncited, "GDPR-17"), "partial");
});

// The erasure inference is partial in every catalog. A judgment citing the erasure code path
// (an admin command or script, not only a DELETE route) replaces it; a manual process kept
// outside the repository cannot be cited, so the control stays partial and asks for records.
test("no-erasure-endpoint: a cited erasure path overrides it, an uncited manual process leaves it partial", () => {
  const root = tmpRepo();
  const loc = [{ path: "app/users.py", startLine: 10, endLine: 12 }];
  for (const [fw, id] of [["gdpr", "GDPR-17"], ["dpdp", "DPDP-12"], ["ccpa", "CCPA-1798.105"]]) {
    const cat = loadCatalog(fw);
    const rule = cat.controls.find((c) => c.id === id).rules.find((r) => r.when.check === "no-erasure-endpoint");
    assert.deepEqual(rule, { when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true }, id);
    const go = (j) => assess({ catalog: cat, scan: { evidence: [noErasure], runs: RUNS }, judgments: j && file([j], { framework: fw }), root });
    assert.equal(controlStatus(go(null), id), "partial", id);
    const admin = go(judgment({ controlId: id, status: "pass", locations: loc, rationale: "An admin command deletes the user and related rows." }));
    assert.deepEqual(byControl(admin, id).map((x) => x.status), ["pass"], id);
    assert.match(byControl(admin, id)[0].explanation, /replaces the scanner inference no-erasure-endpoint/, id);
    const manual = go(judgment({ controlId: id, status: "partial", locations: [], rationale: "Erasure is handled by a support runbook outside the repository.",
      missingOrgEvidence: ["Written erasure procedure and records of handled requests"] }));
    assert.equal(controlStatus(manual, id), "partial", id);
    assert.ok(byControl(manual, id).some((x) => x.id.endsWith("-rule-no-erasure-endpoint")), id);
    // The full route list cited for a fail still turns it into fail.
    const fail = go(judgment({ controlId: id, status: "fail", locations: loc, rationale: "No delete path among all routes." }));
    assert.deepEqual(byControl(fail, id).map((x) => x.status), ["fail"], id);
  }
});

const route = (i) => ({
  id: `EV-route${String(i).padStart(4, "0")}`, tool: "ast-grep", ruleId: "route-inventory", category: "data_subject_rights",
  location: { path: "app/users.py", startLine: i + 1, endLine: i + 1 },
  message: `HTTP route GET /r${i}`, snippet: null, severity: "info", confidence: "medium", provenance: "scanner",
});

test("no-erasure-endpoint finding cites the routes searched, capped, never as violations", () => {
  const root = tmpRepo();
  const routes = Array.from({ length: 25 }, (_, i) => route(i));
  const f = byControl(run(root, null, { evidence: [noErasure, ...routes] }), "GDPR-17");
  assert.equal(f.length, 1);
  assert.equal(f[0].status, "partial");
  assert.equal(f[0].provenance, "scanner");
  assert.equal(f[0].evidence.length, 20);
  assert.deepEqual(f[0].evidence[0], { path: "app/users.py", startLine: 1, endLine: 1, role: "context" });
  assert.ok(f[0].evidence.every((e) => e.role === "context"), "every attached routes/trackers row is context");
  assert.deepEqual(f[0].evidenceIds, [noErasure.id, ...routes.slice(0, 20).map((r) => r.id)]);
  assert.match(f[0].explanation, /Routes searched \(listed as context, not violations\)/);
  assert.match(f[0].explanation, /app\/users\.py:1: HTTP route GET \/r0/);
  assert.doesNotMatch(f[0].explanation, /GET \/r20/);
  assert.deepEqual(validateFinding(f[0]), []);
});

test("context items carry role context; real evidence items do not", () => {
  const root = tmpRepo();
  const real = { ...route(0), ruleId: "no-erasure-endpoint", id: "EV-real000000", location: { path: "app/users.py", startLine: 40, endLine: 41 } };
  const f = byControl(run(root, null, { evidence: [real, route(1), route(2)] }), "GDPR-17")[0];
  const matched = f.evidence.find((e) => e.startLine === 40);
  assert.ok(matched && !("role" in matched), "scanner match location has no role (absent means evidence)");
  const ctx = f.evidence.filter((e) => e.startLine !== 40);
  assert.equal(ctx.length, 2);
  assert.ok(ctx.every((e) => e.role === "context"));
  assert.deepEqual(validateFinding(f), []);
  // judgment-sourced locations are plain evidence
  const j = judgment({ controlId: "GDPR-25" });
  const g = byControl(run(root, file([j]), { evidence: [] }), "GDPR-25")[0];
  assert.ok(g.evidence.length > 0 && g.evidence.every((e) => !("role" in e)));
});

test("no-erasure-endpoint with zero routes has no locations; routes alone never make a finding or pass", () => {
  const root = tmpRepo();
  const f = byControl(run(root, null, { evidence: [noErasure] }), "GDPR-17");
  assert.deepEqual(f[0].evidence, []);
  assert.deepEqual(f[0].evidenceIds, [noErasure.id]);
  assert.doesNotMatch(f[0].explanation, /Routes searched/);
  const only = run(root, null, { evidence: [route(1), route(2)] });
  assert.deepEqual(byControl(only, "GDPR-17").map((x) => x.status), ["unknown"]);
  assert.deepEqual(byControl(only, "GDPR-17")[0].evidence, []);
});

test("routes attach to other rules never, and a judgment citing file:line still overrides", () => {
  const root = tmpRepo();
  const ev = [noErasure, route(1), route(2)];
  const j = judgment({ controlId: "GDPR-17", locations: [{ path: "app/users.py", startLine: 10, endLine: 12 }] });
  const g = byControl(run(root, file([j]), { evidence: ev }), "GDPR-17");
  assert.deepEqual(g.map((x) => x.status), ["pass"]);
  assert.deepEqual(g[0].evidenceIds, []);
  // a pass judgment with no location is still capped, routes in the scan do not help it
  const uncited = byControl(run(root, file([judgment({ controlId: "GDPR-17", status: "pass", locations: [] })]), { evidence: ev }), "GDPR-17");
  assert.ok(!uncited.some((x) => x.status === "pass"));
  // weak-hash findings carry no route context
  const wh = run(root, null, { evidence: [md5, route(1)] }).find((x) => x.id.endsWith("-rule-weak-hash"));
  assert.deepEqual(wh.evidence, [md5.location]);
});

// tracker-without-gpc is the second absence inference with no location of its own.
const noGpc = {
  id: "EV-nogpc0000", tool: "ast-grep", ruleId: "tracker-without-gpc", category: "consent",
  location: null,
  message: "Heuristic inference: 2 advertising/analytics SDK or tag reference(s) found, but no code reads the Sec-GPC header or navigator.globalPrivacyControl. Trackers: app/users.py:1; app/users.py:2",
  snippet: null, severity: "medium", confidence: "low", provenance: "scanner",
};
const tracker = (i) => ({
  id: `EV-trk${String(i).padStart(5, "0")}`, tool: "ast-grep", ruleId: "tracker-sdk", category: "consent",
  location: { path: "app/users.py", startLine: i + 1, endLine: i + 1 },
  message: "Advertising, analytics or session-replay SDK or tag", snippet: null, severity: "info", confidence: "high", provenance: "scanner",
});
const runCcpa = (root, judgments, evidence) =>
  assess({ catalog: loadCatalog("ccpa"), scan: { evidence, runs: RUNS }, judgments, root });

test("tracker-without-gpc finding cites the trackers found, capped, never as violations", () => {
  const root = tmpRepo();
  const trackers = Array.from({ length: 23 }, (_, i) => tracker(i));
  const f = byControl(runCcpa(root, null, [noGpc, ...trackers]), "CCPA-1798.135");
  assert.equal(f.length, 1);
  assert.equal(f[0].status, "partial");
  assert.equal(f[0].confidence, "low", "confidence comes from the inference, not the high-confidence trackers");
  assert.equal(f[0].evidence.length, 20);
  assert.deepEqual(f[0].evidence[0], { path: "app/users.py", startLine: 1, endLine: 1, role: "context" });
  assert.ok(f[0].evidence.every((e) => e.role === "context"), "every attached routes/trackers row is context");
  assert.deepEqual(f[0].evidenceIds, [noGpc.id, ...trackers.slice(0, 20).map((t) => t.id)]);
  assert.match(f[0].explanation, /Trackers found \(listed as context, not violations\)/);
  assert.doesNotMatch(f[0].explanation, /Routes searched/);
  assert.match(f[0].explanation, /- and 3 more$/);
  // the inference's own tracker list is not repeated above the context list
  assert.match(f[0].explanation, /Trackers: see below\./);
  assert.doesNotMatch(f[0].explanation, /Trackers: app\/users\.py:1;/);
  assert.deepEqual(validateFinding(f[0]), []);
});

test("tracker-without-gpc with no tracker items has no locations; trackers alone never make a pass", () => {
  const root = tmpRepo();
  const f = byControl(runCcpa(root, null, [noGpc]), "CCPA-1798.135");
  assert.deepEqual(f[0].evidence, []);
  assert.deepEqual(f[0].evidenceIds, [noGpc.id]);
  assert.doesNotMatch(f[0].explanation, /Trackers found/);
  assert.match(f[0].explanation, /Trackers: app\/users\.py:1; app\/users\.py:2/, "message kept whole without context");
  const only = byControl(runCcpa(root, null, [tracker(1)]), "CCPA-1798.135");
  assert.ok(!only.some((x) => x.status === "pass"));
  assert.ok(!only.some((x) => x.id.endsWith("-rule-tracker-without-gpc")));
});

test("erasure context is not listed twice: the inference's route list is cut when routes are attached", () => {
  const root = tmpRepo();
  const f = byControl(run(root, null, { evidence: [noErasure, route(2), route(6)] }), "GDPR-17");
  assert.match(f[0].explanation, /Routes: see below\./);
  assert.doesNotMatch(f[0].explanation, /GET \/users; /);
  assert.equal(f[0].explanation.match(/GET \/r2/g).length, 1);
});

const piiLog = {
  id: "EV-piilog000", tool: "ast-grep", ruleId: "pii-log", category: "logging_errors",
  location: { path: "app/users.py", startLine: 5, endLine: 5 },
  message: "Personal data field passed to a logger", snippet: "logger.info(user.email)",
  severity: "medium", confidence: "medium", provenance: "scanner",
};

test("GDPR-32 pii-log is partial (name heuristic, not a code-proven gap) and not overridable; weak-hash still fails", () => {
  const root = tmpRepo();
  const alone = byControl(run(root, null, { evidence: [piiLog] }), "GDPR-32");
  assert.deepEqual(alone.map((x) => x.status), ["partial"]);
  assert.deepEqual(alone[0].evidence, [piiLog.location]);
  // a judgment citing file:line does not replace the pii-log finding: the rule is not overridable
  const j = judgment({ controlId: "GDPR-32", status: "partial", rationale: "app/users.py:5 logs a template name, not an address." });
  const over = byControl(run(root, file([j]), { evidence: [piiLog, md5] }), "GDPR-32");
  assert.ok(over.some((x) => x.id.endsWith("-rule-pii-log") && x.status === "partial"));
  // weak-hash is not overridable: it stays and the control is still failed
  assert.ok(over.some((x) => x.id.endsWith("-rule-weak-hash") && x.status === "fail"));
  assert.equal(controlStatus(over, "GDPR-32"), "fail");
  // without a location the judgment does not replace it
  const uncited = byControl(run(root, file([judgment({ controlId: "GDPR-32", status: "partial", locations: [] })]), { evidence: [piiLog] }), "GDPR-32");
  assert.ok(uncited.some((x) => x.id.endsWith("-rule-pii-log")));
});

test("an overridable fail rule (SOC2-CC6.7 tls-verify-disabled) is replaced only with a citation", () => {
  const root = tmpRepo();
  const cat = loadCatalog("soc2");
  const tls = { ...md5, id: "EV-tlsoff0000", ruleId: "tls-verify-disabled", category: "crypto", message: "TLS verification disabled" };
  const go = (j) => assess({ catalog: cat, scan: { evidence: [tls], runs: RUNS }, judgments: j && file([j], { framework: "soc2" }), root });
  assert.equal(controlStatus(go(null), "SOC2-CC6.7"), "fail");
  const cited = go(judgment({ controlId: "SOC2-CC6.7", status: "partial", locations: [{ path: "app/users.py", startLine: 1, endLine: 2 }] }));
  assert.deepEqual(byControl(cited, "SOC2-CC6.7").map((x) => x.status), ["partial"]);
  const uncited = go(judgment({ controlId: "SOC2-CC6.7", status: "partial", locations: [] }));
  assert.equal(controlStatus(uncited, "SOC2-CC6.7"), "fail");
});

test("every finding is valid and has a title", () => {
  const root = tmpRepo();
  const f = run(root, file([judgment(), judgment({ controlId: "GDPR-32", title: "Passwords hashed with MD5 elsewhere" })]), { evidence: [md5, noErasure] });
  for (const x of f) {
    assert.deepEqual(validateFinding(x), [], JSON.stringify(x));
    assert.ok(x.title.length > 0);
    assert.equal(x.framework, "gdpr");
  }
  assert.equal(new Set(f.map((x) => x.id)).size, f.length, "ids unique");
  assert.ok(f.some((x) => x.title === "Passwords hashed with MD5 elsewhere"));
});

test("assess refuses invalid judgments", () => {
  const root = tmpRepo();
  assert.throws(() => run(root, file([judgment({ controlId: "nope" })])), /nope/);
});

test("schema file matches validator", () => {
  const s = JSON.parse(fs.readFileSync(SCHEMA, "utf8"));
  assert.equal(s.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.deepEqual([...s.required].sort(), [...JUDGMENTS_FILE_REQUIRED].sort());
  assert.equal(s.additionalProperties, false);
  const j = s.$defs.judgment;
  assert.deepEqual([...j.required].sort(), [...JUDGMENT_REQUIRED].sort());
  assert.deepEqual(Object.keys(j.properties).sort(), [...JUDGMENT_KEYS].sort());
  assert.equal(j.additionalProperties, false);
  assert.deepEqual(j.properties.status.enum, [...STATUS]);
  assert.deepEqual(j.properties.confidence.enum, [...CONFIDENCE]);
  assert.equal(j.properties.rationale.maxLength, MAX_RATIONALE);
  const loc = s.$defs.location;
  assert.deepEqual([...loc.required].sort(), ["endLine", "path", "startLine"]);
  assert.equal(loc.additionalProperties, false);
});

// ---- CLI ----

function cli(args) {
  return spawnSync(process.execPath, [ASSESS, ...args], { encoding: "utf8" });
}
function workDir({ evidence = [md5], runs = RUNS, root, out = fs.mkdtempSync(path.join(os.tmpdir(), "ca-assess-out-")) } = {}) {
  fs.mkdirSync(path.join(out, ".work"), { recursive: true });
  fs.writeFileSync(path.join(out, ".work", "profile.json"), JSON.stringify({
    root, linesByLanguage: { python: 2 }, frameworks: [], packageManagers: [], datastores: [], gitSha: null, gitDirty: false,
  }));
  fs.writeFileSync(path.join(out, ".work", "evidence.json"), JSON.stringify(evidence));
  fs.writeFileSync(path.join(out, ".work", "runs.json"), JSON.stringify(runs));
  return out;
}

test("cli writes findings and prints every validation error", () => {
  const root = tmpRepo();
  const out = workDir({ root });
  const r = cli(["--framework", "gdpr", "--root", root, "--out", out]);
  assert.equal(r.status, 0, r.stderr);
  const f = JSON.parse(fs.readFileSync(path.join(out, ".work", "findings.gdpr.json"), "utf8"));
  assert.ok(f.some((x) => x.controlId === "GDPR-32" && x.status === "fail"));

  const jf = path.join(out, "judgments.json");
  fs.writeFileSync(jf, JSON.stringify(file([
    judgment({ controlId: "GDPR-99" }),
    judgment({ controlId: "GDPR-7", locations: [{ path: "../../etc/passwd", startLine: 1, endLine: 1 }] }),
  ])));
  const bad = cli(["--framework", "gdpr", "--root", root, "--out", out, "--judgments", jf]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /GDPR-99/);
  assert.match(bad.stderr, /\.\.\/\.\.\/etc\/passwd|must not contain/);
});

test("cli usage errors exit 2", () => {
  const root = tmpRepo();
  const out = workDir({ root });
  const r = cli(["--framework", "nope", "--root", root, "--out", out]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /gdpr/);
  const big = path.join(out, "big.json");
  fs.writeFileSync(big, " ".repeat(2 * 1024 * 1024 + 1));
  const r2 = cli(["--framework", "gdpr", "--root", root, "--out", out, "--judgments", big]);
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /2 MB|too large/);
  const r3 = cli(["--framework", "gdpr", "--root", root, "--out", fs.mkdtempSync(path.join(os.tmpdir(), "ca-empty-"))]);
  assert.equal(r3.status, 2);
  assert.match(r3.stderr, /scan\.mjs/);
});

test("rejects judgments for scanner-only controls", () => {
  const root = tmpRepo();
  const cat = structuredClone(catalog);
  cat.controls.find((c) => c.id === "GDPR-32").assessment = "scanner";
  const errs = validateJudgments(file([judgment({ controlId: "GDPR-32" })]), cat, root, []);
  assert.equal(errs.length, 1, errs.join("\n"));
  assert.match(errs[0], /GDPR-32.*scanner rules only.*valid ids: .*GDPR-17/);
  assert.ok(!/valid ids: .*GDPR-32/.test(errs[0]));
});

// ---- fix round 1 ----

test("rejects citations of vendored, minified and oversized files", () => {
  const root = tmpRepo();
  fs.mkdirSync(path.join(root, "node_modules", "lib"), { recursive: true });
  fs.writeFileSync(path.join(root, "node_modules", "lib", "index.js"), "a\nb\n");
  fs.writeFileSync(path.join(root, "app", "bundle.min.js"), "a\n");
  fs.writeFileSync(path.join(root, "app", "big.py"), "x\n".repeat(600 * 1024));
  fs.symlinkSync(path.join(root, "node_modules", "lib"), path.join(root, "app", "vendored"));
  const at = (p) => ({ path: p, startLine: 1, endLine: 1 });
  const errs = validateJudgments(file([judgment({ locations: [
    at("node_modules/lib/index.js"), at("app/bundle.min.js"), at("app/big.py"), at("app/vendored/index.js"),
  ] })]), catalog, root, []);
  const has = (i, re) => assert.ok(errs.some((e) => e.includes(`locations[${i}]`) && re.test(e)), `${i} ${re}\n${errs.join("\n")}`);
  has(0, /excluded vendored\/generated/);
  has(1, /excluded vendored\/generated|minified/);
  has(2, /larger than 1048576 bytes/);
  has(3, /excluded vendored\/generated/);
});

test("rejects citations of the tool's own output and the judgments file", () => {
  const root = tmpRepo();
  const out = path.join(root, "compliance-reports");
  fs.mkdirSync(path.join(out, ".work"), { recursive: true });
  fs.writeFileSync(path.join(out, ".work", "evidence.json"), "[\n]\n");
  const jfPath = path.join(root, "judgments.json");
  fs.writeFileSync(jfPath, "{\n}\n");
  const at = (p) => ({ path: p, startLine: 1, endLine: 1 });
  const jf = file([judgment({ locations: [at("compliance-reports/.work/evidence.json"), at("judgments.json")] })]);
  const errs = validateJudgments(jf, catalog, root, [], { outDir: out, judgmentsFile: jfPath });
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /--out directory/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]/.test(e) && /judgments file itself/.test(e)), errs.join("\n"));
  // assess() applies the same rule.
  assert.throws(() => assess({ catalog, scan: { evidence: [], runs: RUNS }, judgments: jf, root, outDir: out, judgmentsFile: jfPath }), /--out directory/);
});

test("cli rejects citing its own output inside the audited repo", () => {
  const root = tmpRepo();
  const out = workDir({ root, out: path.join(root, "compliance-reports") });
  const jf = path.join(root, "j.json");
  fs.writeFileSync(jf, JSON.stringify(file([judgment({ locations: [{ path: "compliance-reports/.work/evidence.json", startLine: 1, endLine: 1 }] })])));
  const r = cli(["--framework", "gdpr", "--out", out, "--judgments", jf]);
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /--out directory/);
});

test("cli root defaults to the scanned root and must match it", () => {
  const root = tmpRepo();
  const out = workDir({ root });
  const r = cli(["--framework", "gdpr", "--out", out]);
  assert.equal(r.status, 0, r.stderr);
  const other = tmpRepo();
  const bad = cli(["--framework", "gdpr", "--root", other, "--out", out]);
  assert.equal(bad.status, 2);
  assert.ok(bad.stderr.includes(other) && bad.stderr.includes(root), bad.stderr);
});

test("not_applicable cannot replace an overridable rule and needs evidence", () => {
  const root = tmpRepo();
  const loc = [{ path: "app/users.py", startLine: 1, endLine: 2 }];
  const na = run(root, file([judgment({ controlId: "GDPR-17", status: "not_applicable", locations: loc })]), { evidence: [noErasure] });
  assert.equal(controlStatus(na, "GDPR-17"), "partial");
  assert.ok(byControl(na, "GDPR-17").some((x) => x.id.endsWith("-rule-no-erasure-endpoint")), "scanner finding stays");
  const unk = run(root, file([judgment({ controlId: "GDPR-17", status: "unknown", locations: loc })]), { evidence: [noErasure] });
  assert.equal(controlStatus(unk, "GDPR-17"), "partial");
  assert.ok(byControl(unk, "GDPR-17").some((x) => x.id.endsWith("-rule-no-erasure-endpoint")), "scanner finding stays");
  const partial = run(root, file([judgment({ controlId: "GDPR-17", status: "partial", locations: loc })]), { evidence: [noErasure] });
  assert.deepEqual(byControl(partial, "GDPR-17").map((x) => x.status), ["partial"]);
  const uncited = run(root, file([judgment({ status: "not_applicable", locations: [] })]), { evidence: [] });
  assert.equal(byControl(uncited, "GDPR-25")[0].status, "unknown");
  const cited = run(root, file([judgment({ status: "not_applicable" })]), { evidence: [] });
  assert.equal(byControl(cited, "GDPR-25")[0].status, "not_applicable");
});

test("location errors echo the failing field's value", () => {
  const root = tmpRepo();
  const errs = validateJudgments(file([judgment({ locations: [
    { path: "app/users.py", startLine: "seven", endLine: 1 },
    { path: "./app/users.py", startLine: 1, endLine: 1 },
  ] })]), catalog, root, []);
  const start = errs.find((e) => /locations\[0\]\.startLine/.test(e));
  assert.ok(start && /"seven"/.test(start) && !/app\/users\.py/.test(start), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]\.path/.test(e) && /"\.\/app\/users\.py"/.test(e)), errs.join("\n"));
});

// ---- fix round 2 ----

test("--repo layout: root inside --out still accepts citations", () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ca-assess-repo-"));
  const root = path.join(out, ".work", "repo");
  fs.mkdirSync(path.join(root, "app"), { recursive: true });
  fs.writeFileSync(path.join(root, "app", "x.py"), "def delete_user(id):\n    db.delete(id)\n");
  workDir({ root, out, evidence: [] });
  const jfPath = path.join(out, ".work", "judgments.gdpr.json");
  const ok = file([judgment({ locations: [{ path: "app/x.py", startLine: 1, endLine: 2 }] })]);
  assert.deepEqual(validateJudgments(ok, catalog, root, [], { outDir: out, judgmentsFile: jfPath }), []);
  fs.writeFileSync(jfPath, JSON.stringify(ok));
  const r = cli(["--framework", "gdpr", "--out", out, "--judgments", jfPath]);
  assert.equal(r.status, 0, r.stderr);
  const f = JSON.parse(fs.readFileSync(path.join(out, ".work", "findings.gdpr.json"), "utf8"));
  assert.equal(f.find((x) => x.controlId === "GDPR-25").status, "pass");
  // The judgments file is still never citable, even when it sits inside the root.
  const inRoot = path.join(root, "judgments.json");
  fs.writeFileSync(inRoot, "{\n}\n");
  const bad = file([judgment({ locations: [{ path: "judgments.json", startLine: 1, endLine: 1 }] })]);
  const errs = validateJudgments(bad, catalog, root, [], { outDir: out, judgmentsFile: inRoot });
  assert.ok(errs.some((e) => /judgments file itself/.test(e)), errs.join("\n"));
  // Nor can the agent reach OUT/.work outputs from the clone.
  const esc = file([judgment({ locations: [{ path: "../evidence.json", startLine: 1, endLine: 1 }] })]);
  assert.ok(validateJudgments(esc, catalog, root, [], { outDir: out, judgmentsFile: jfPath }).length > 0);
});

// ---- fix round 3 ----

function outputs(out) {
  fs.mkdirSync(path.join(out, ".work"), { recursive: true });
  fs.writeFileSync(path.join(out, ".work", "evidence.json"), "[\n]\n");
  fs.writeFileSync(path.join(out, "gdpr-report.html"), "<html>\n</html>\n");
  fs.writeFileSync(path.join(out, "ccpa-cpra-report.html"), "<html>\n</html>\n");
}
const at1 = (p) => ({ path: p, startLine: 1, endLine: 1 });
const citeErrors = (root, out, jfPath, paths) =>
  validateJudgments(file([judgment({ locations: paths.map(at1) })]), catalog, root, [], { outDir: out, judgmentsFile: jfPath });

test("out equal to root: tool outputs rejected, source accepted", () => {
  const root = tmpRepo();
  outputs(root);
  const jfPath = path.join(root, ".work", "judgments.gdpr.json");
  const errs = citeErrors(root, root, jfPath, [".work/evidence.json", "gdpr-report.html", "ccpa-cpra-report.html", "app/users.py"]);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /\.work folder/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]/.test(e) && /report in the --out/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[2\]/.test(e) && /report in the --out/.test(e)), errs.join("\n"));
  assert.ok(!errs.some((e) => /locations\[3\]/.test(e)), errs.join("\n"));
});

test("out inside root: tool outputs rejected, source accepted", () => {
  const root = tmpRepo();
  const out = path.join(root, "compliance-reports");
  outputs(out);
  const errs = citeErrors(root, out, null,
    ["compliance-reports/.work/evidence.json", "compliance-reports/gdpr-report.html", "app/users.py"]);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /\.work folder/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[1\]/.test(e) && /report in the --out/.test(e)), errs.join("\n"));
  assert.ok(!errs.some((e) => /locations\[2\]/.test(e)), errs.join("\n"));
});

test("--repo layout: clone files accepted, outputs and judgments file rejected", () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ca-assess-repo3-"));
  outputs(out);
  const root = path.join(out, ".work", "repo");
  fs.mkdirSync(path.join(root, "app"), { recursive: true });
  fs.writeFileSync(path.join(root, "app", "x.py"), "a\nb\n");
  // A file named like a report inside the clone is source, not output.
  fs.writeFileSync(path.join(root, "gdpr-report.html"), "<p>\n");
  const jfPath = path.join(root, "judgments.json");
  fs.writeFileSync(jfPath, "{\n}\n");
  const errs = citeErrors(root, out, jfPath, ["app/x.py", "gdpr-report.html", "../evidence.json", "judgments.json"]);
  assert.ok(!errs.some((e) => /locations\[0\]/.test(e)), errs.join("\n"));
  assert.ok(!errs.some((e) => /locations\[1\]/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[2\]/.test(e)), errs.join("\n"));
  assert.ok(errs.some((e) => /locations\[3\]/.test(e) && /judgments file itself/.test(e)), errs.join("\n"));
});

// ---- final review fixes ----

test("I2: a failed npm-audit run is a scanner gap for GDPR-32", () => {
  const root = tmpRepo();
  const runs = [okRun("ast-grep"), okRun("gitleaks"), okRun("eslint"),
    { name: "npm-audit", version: null, status: "failed", detail: "registry error", evidenceCount: 0, consent: "not_needed" }];
  const f = run(root, file([judgment({ controlId: "GDPR-32", status: "partial", locations: [] })]), { evidence: [], runs });
  assert.equal(controlStatus(f, "GDPR-32"), "unknown");
  assert.match(byControl(f, "GDPR-32")[0].explanation, /npm-audit failed/);
});

test("I2: SCANNER_CATEGORIES keys are scanner run names", async () => {
  const { SCANNER_CATEGORIES } = await import("../skills/compliance-auditor/scripts/lib/rules.mjs");
  const { SCANNERS } = await import("../skills/compliance-auditor/scripts/lib/scanners/index.mjs");
  const names = SCANNERS.map((s) => s.name);
  for (const key of Object.keys(SCANNER_CATEGORIES)) assert.ok(names.includes(key), `${key} is not a scanner name (${names.join(", ")})`);
  // semgrep is left out on purpose (it only refines ast-grep's pii-log check).
  assert.deepEqual(names.filter((n) => !Object.hasOwn(SCANNER_CATEGORIES, n)), ["semgrep"]);
});

test("I3: case-folded citations of tool output and vendored code are refused (macOS)", () => {
  const root = tmpRepo();
  // On a case-insensitive disk "out" and "Out" are one directory. This Linux test makes the
  // on-disk name "Out" and passes --out as ".../out"; foldCase must treat them as the same.
  outputs(path.join(root, "Out"));
  fs.mkdirSync(path.join(root, "Node_Modules", "x"), { recursive: true });
  fs.writeFileSync(path.join(root, "Node_Modules", "x", "index.js"), "a\n");
  const cite = ["Out/.work/evidence.json", "Out/GDPR-REPORT.html", "Node_Modules/x/index.js", "app/users.py"];
  fs.copyFileSync(path.join(root, "Out", "gdpr-report.html"), path.join(root, "Out", "GDPR-REPORT.html"));
  const jf = file([judgment({ locations: cite.map(at1) })]);
  const folded = validateJudgments(jf, catalog, root, [], { outDir: path.join(root, "out"), foldCase: true });
  assert.ok(folded.some((e) => /locations\[0\]/.test(e) && /\.work folder/.test(e)), folded.join("\n"));
  assert.ok(folded.some((e) => /locations\[1\]/.test(e) && /report in the --out/.test(e)), folded.join("\n"));
  assert.ok(folded.some((e) => /locations\[2\]/.test(e) && /excluded/.test(e)), folded.join("\n"));
  assert.ok(!folded.some((e) => /locations\[3\]/.test(e)), folded.join("\n"));
  const exact = validateJudgments(jf, catalog, root, [], { outDir: path.join(root, "out"), foldCase: false });
  if (fs.existsSync(path.join(root, "out"))) {
    // Case-insensitive disk (macOS): "out" is "Out", and the on-disk real path of --out
    // catches the citations even without folding.
    assert.ok(exact.some((e) => /locations\[0\]/.test(e) && /\.work folder/.test(e)), exact.join("\n"));
    assert.ok(exact.some((e) => /locations\[1\]/.test(e) && /report in the --out/.test(e)), exact.join("\n"));
  } else {
    // Case-sensitive disk (Linux): these really are different directories, so nothing is refused.
    assert.ok(!exact.some((e) => /locations\[[01]\]/.test(e)), exact.join("\n"));
  }
});

test("I3: a symlink into .work is refused when OUT == ROOT", () => {
  const root = tmpRepo();
  outputs(root);
  fs.symlinkSync(path.join(".work", "evidence.json"), path.join(root, "notes.json"));
  const errs = citeErrors(root, root, null, ["notes.json", "app/users.py"]);
  assert.ok(errs.some((e) => /locations\[0\]/.test(e) && /\.work folder/.test(e)), errs.join("\n"));
  assert.ok(!errs.some((e) => /locations\[1\]/.test(e)), errs.join("\n"));
});
