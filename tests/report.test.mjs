import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  buildReportData, renderReport, reportFileName, writeReport,
} from "../skills/compliance-auditor/scripts/report.mjs";
import { collectProvenance } from "../skills/compliance-auditor/scripts/lib/provenance.mjs";
import { listFrameworks, loadCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL = path.join(HERE, "..", "skills", "compliance-auditor");
const TEMPLATE_PATH = path.join(SKILL, "assets", "report-template.html");
const REPORT_SCRIPT = path.join(SKILL, "scripts", "report.mjs");
const EXAMPLE = JSON.parse(fs.readFileSync(path.join(HERE, "fixtures", "report-data.example.json"), "utf8"));
const template = () => fs.readFileSync(TEMPLATE_PATH, "utf8");
const DISCLAIMER = "Automated technical assessment. Not a legal opinion or certification.";
const OPEN_TAG = '<script type="application/json" id="report-data">';

// Keys the generated data has beyond the approved example (needed by the global constraints).
const EXTRA_KEYS = new Set(["meta.ruleset_version"]);

function tmpRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ca-report-"));
  fs.mkdirSync(path.join(root, "app"));
  fs.writeFileSync(path.join(root, "app", "security.py"),
    ["import hashlib", "", "def hash_password(p):", "    return hashlib.md5(p.encode()).hexdigest()", ""].join("\n"));
  fs.writeFileSync(path.join(root, "app", "users.py"),
    Array.from({ length: 20 }, (_, i) => `line ${i + 1}`).join("\n") + "\n");
  return root;
}

const catalog = () => ({
  framework: "gdpr", title: "EU General Data Protection Regulation (GDPR)", version: "gdpr-2026.12",
  controls: [
    ctrl("GDPR-32", "Security of processing", "scanner", false, "high"),
    ctrl("GDPR-17", "Right to erasure", "agent", false, "high"),
    ctrl("GDPR-30", "Records of processing activities", "organizational", true, "medium"),
    ctrl("GDPR-25", "Data protection by design and by default", "agent", false, "medium"),
  ],
});
function ctrl(id, title, assessment, orgEvidenceRequired, defaultSeverity) {
  return {
    id, title, reference: "Art. " + id.slice(5), referenceUrl: "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
    summary: "s", evidenceCategories: ["crypto"], assessment, orgEvidenceRequired, agentQuestions: [],
    rules: [], remediation: "r", defaultSeverity,
  };
}

const evidence = () => [{
  id: "EV-aaaaaaaaaa", tool: "ast-grep", ruleId: "weak-hash", category: "crypto",
  location: { path: "app/security.py", startLine: 4, endLine: 4 },
  message: "MD5 used for passwords", snippet: "    return hashlib.md5(p.encode()).hexdigest()",
  severity: "critical", confidence: "high", provenance: "scanner",
}];

function finding(over) {
  return {
    id: "F-001", framework: "gdpr", controlId: "GDPR-32", title: "Passwords hashed with MD5",
    severity: "critical", status: "fail", evidence: [{ path: "app/security.py", startLine: 4, endLine: 4 }],
    evidenceIds: ["EV-aaaaaaaaaa"], explanation: "MD5 is fast.", recommendation: "Use argon2id.",
    confidence: "high", provenance: "scanner", missingOrgEvidence: [], ...over,
  };
}

const findings = () => [
  finding(),
  finding({
    id: "F-002", controlId: "GDPR-17", title: "No erasure endpoint", severity: "high", status: "fail",
    evidence: [{ path: "app/users.py", startLine: 3, endLine: 30 }], evidenceIds: [],
    provenance: "source_inspection", confidence: "medium",
    missingOrgEvidence: ["Erasure request procedure"],
  }),
  finding({
    id: "F-003", controlId: "GDPR-30", title: "No ROPA", severity: "medium", status: "pass",
    evidence: [{ path: "app/users.py", startLine: 1, endLine: 1 }], evidenceIds: [],
    provenance: "ai_inference", confidence: "low",
    missingOrgEvidence: ["Record of processing activities (ROPA)", "Erasure request procedure"],
  }),
];

const profile = (root) => ({
  root, linesByLanguage: { python: 25 }, frameworks: ["fastapi"], packageManagers: ["pip"],
  datastores: ["postgresql"], gitSha: null, gitDirty: false,
});

const runs = () => [
  { name: "ast-grep", version: "0.51.3", status: "ok", detail: "", evidenceCount: 1, consent: "not_needed" },
  { name: "semgrep", version: null, status: "missing", detail: "not installed", evidenceCount: 0, consent: "not_needed" },
  { name: "eslint", version: null, status: "skipped", detail: "needs build tools", evidenceCount: 0, consent: "declined" },
  { name: "clippy", version: "1.83.0", status: "ok", detail: "", evidenceCount: 0, consent: "user_approved" },
  { name: "gitleaks", version: "8.21.0", status: "timeout", detail: "after 120 s", evidenceCount: 0, consent: "not_needed" },
];

const prov = () => ({
  skillVersion: "0.3.0", catalogVersion: "gdpr-2026.12", rulesetVersion: "rules-0123456789",
  scanners: [{ name: "ast-grep", version: "0.51.3" }], buildToolsRan: true,
  gitSha: null, gitDirty: false, assessedAt: "2026-12-08T14:32:10.000Z",
});

function build(over = {}) {
  const root = over.root ?? tmpRepo();
  return buildReportData({
    catalog: catalog(), findings: findings(), evidence: evidence(), profile: profile(root),
    runs: runs(), prov: prov(), ...over,
  });
}

function dataBlock(html) {
  const start = html.indexOf(OPEN_TAG);
  assert.ok(start >= 0, "data block missing");
  const from = start + OPEN_TAG.length;
  const end = html.indexOf("</script>", from);
  return { json: html.slice(from, end), before: html.slice(0, start), after: html.slice(end) };
}

const typeOf = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
// Maps whose keys are data, not schema.
const MAPS = new Set(["meta.languages"]);

function compareShape(actual, expected, p, errors) {
  const ta = typeOf(actual), te = typeOf(expected);
  if (ta !== te) return errors.push(`${p}: ${ta} != ${te}`);
  if (te === "array") {
    if (expected.length === 0) return;
    if (actual.length === 0) return;
    const sample = expected.find((x) => typeOf(x) !== "array" || x.length) ?? expected[0];
    actual.forEach((x, i) => compareShape(x, mergeSamples(expected) ?? sample, `${p}[${i}]`, errors));
  } else if (te === "object") {
    if (MAPS.has(p)) {
      const vt = typeOf(Object.values(expected)[0]);
      for (const [k, v] of Object.entries(actual)) if (typeOf(v) !== vt) errors.push(`${p}.${k}: ${typeOf(v)} != ${vt}`);
      return;
    }
    const at = (k) => (p ? `${p}.${k}` : k);
    const ka = Object.keys(actual).filter((k) => !EXTRA_KEYS.has(at(k))).sort();
    const ke = Object.keys(expected).sort();
    if (ka.join() !== ke.join()) return errors.push(`${p}: keys [${ka}] != [${ke}]`);
    for (const k of ke) compareShape(actual[k], expected[k], at(k), errors);
  }
}
// For arrays of objects, use an element whose nested arrays are non-empty when one exists.
function mergeSamples(arr) {
  if (typeOf(arr[0]) !== "object") return undefined;
  return arr.find((o) => Object.values(o).every((v) => !Array.isArray(v) || v.length)) ?? arr[0];
}

test("report data matches example shape", () => {
  const data = build();
  const errors = [];
  compareShape(data, EXAMPLE, "", errors);
  assert.deepEqual(errors, []);
  for (const k of EXTRA_KEYS) {
    const [, ...rest] = k.split(".");
    assert.equal(typeof rest.reduce((o, x) => o[x], data.meta), "string", k);
  }
});

test("template has one placeholder", () => {
  const t = template();
  assert.equal(t.split("__REPORT_DATA__").length - 1, 1);
  assert.ok(t.includes(OPEN_TAG + "__REPORT_DATA__</script>"));
});

test("template never uses innerHTML", () => {
  const t = template();
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"]) {
    assert.ok(!t.includes(bad), `template uses ${bad}`);
  }
});

test("report is self contained", () => {
  const html = renderReport(template(), build());
  assert.ok(!/<link\b/i.test(html), "no <link> tags");
  assert.ok(!/<(script|img|iframe|audio|video|source|embed|object)\b[^>]*\bsrc\s*=/i.test(html), "no external src");
  assert.ok(!/@import/i.test(html), "no @import");
  assert.ok(!/url\(\s*["']?https?:/i.test(html), "no remote CSS urls");
  const { before, after } = dataBlock(html);
  const urls = (before + after).match(/https?:\/\/[^\s"')]+/g) ?? [];
  for (const u of urls) assert.equal(u, "http://www.w3.org/2000/svg", `unexpected URL outside data: ${u}`);
});

test("context role reaches the report data and the template renders the context tag safely", () => {
  const data = build({
    findings: [finding({
      id: "F-007", controlId: "GDPR-17", status: "partial",
      evidence: [
        { path: "app/security.py", startLine: 4, endLine: 4 },
        { path: "app/users.py", startLine: 3, endLine: 3, role: "context" },
      ],
      evidenceIds: [],
    })],
  });
  const ev = data.findings[0].evidence;
  assert.equal(ev.find((e) => e.path === "app/security.py").role, "evidence");
  assert.equal(ev.find((e) => e.path === "app/users.py").role, "context");
  const html = renderReport(template(), data);
  assert.match(html, /"role":"context"/);
  assert.match(html, /class:"ctx-tag",text:"context"/);
  assert.match(html, /text:f\.context_heading\|\|"Context \(not violations\)"/);
  assert.equal(data.findings[0].context_heading, "Context (not violations)");
  assert.match(html, /e\.role!=="context"/);
  assert.ok(!/innerHTML/.test(html));
  // a context-only finding never makes a pass
  const only = build({
    findings: [finding({ controlId: "GDPR-25", status: "pass", evidence: [{ path: "app/users.py", startLine: 3, endLine: 3, role: "context" }], evidenceIds: [] })],
  });
  assert.equal(only.controls.find((c) => c.id === "GDPR-25").status, "unknown");
});

test("context heading follows the kind of linked context evidence", () => {
  const ctxEv = (id, ruleId, line) => ({
    id, tool: "ast-grep", ruleId, category: "consent", location: { path: "app/users.py", startLine: line, endLine: line },
    message: "m", snippet: "x", severity: "info", confidence: "high", provenance: "scanner",
  });
  const ev = [ctxEv("EV-route00000", "route-inventory", 3), ctxEv("EV-trackr0000", "tracker-sdk", 5)];
  const heading = (ids, lines) => build({
    evidence: ev,
    findings: [finding({
      controlId: "GDPR-17", status: "partial", evidenceIds: ids,
      evidence: lines.map((l) => ({ path: "app/users.py", startLine: l, endLine: l, role: "context" })),
    })],
  }).findings[0].context_heading;
  assert.equal(heading(["EV-route00000"], [3]), "Routes searched (not violations)");
  assert.equal(heading(["EV-trackr0000"], [5]), "Trackers found (not violations)");
  assert.equal(heading(["EV-route00000", "EV-trackr0000"], [3, 5]), "Context (not violations)");
  assert.equal(heading([], [3]), "Context (not violations)");
  const html = renderReport(template(), build({ evidence: ev, findings: [finding({ evidenceIds: ["EV-route00000"], evidence: [{ path: "app/users.py", startLine: 3, endLine: 3, role: "context" }] })] }));
  assert.match(html, /"context_heading":"Routes searched \(not violations\)"/);
});

test("report escapes hostile content", () => {
  const root = tmpRepo();
  const hostileName = "<img src=x onerror=alert(1)>.py";
  fs.writeFileSync(path.join(root, hostileName), "x = 1\n<!-- y -->\n");
  const snippet = "</script><script>alert(1)</script> <!-- c --> __REPORT_DATA__ $& $` $' $$";
  const message = "msg __REPORT_DATA__ $&$' $` </SCRIPT> <!--";
  const ev = [{ ...evidence()[0], snippet, message }];
  const f = [
    finding({ title: message, explanation: message, recommendation: "$'$&$`" }),
    finding({
      id: "F-002", controlId: "GDPR-25", status: "partial", severity: "medium", title: "t",
      evidence: [{ path: hostileName, startLine: 1, endLine: 2 }], evidenceIds: [],
      missingOrgEvidence: [message],
    }),
  ];
  const data = build({ root, evidence: ev, findings: f });
  const html = renderReport(template(), data);
  const { json, before, after } = dataBlock(html);
  assert.ok(!json.includes("<"), "data block contains <");
  assert.ok(!(before + after).includes("__REPORT_DATA__"), "placeholder outside data block");
  assert.deepEqual(JSON.parse(json), data);
  const back = JSON.parse(json);
  const f1 = back.findings.find((x) => x.id === "F-001");
  assert.equal(f1.evidence[0].snippet, snippet);
  assert.equal(f1.title, message);
  assert.equal(f1.recommendation, "$'$&$`");
  const f2 = back.findings.find((x) => x.id === "F-002");
  assert.equal(f2.evidence[0].path, hostileName);
  assert.equal(f2.evidence[0].snippet, "x = 1\n<!-- y -->");
  assert.equal(html.split(OPEN_TAG).length - 1, 1);
  assert.equal((html.match(/<\/script>/gi) ?? []).length, (template().match(/<\/script>/gi) ?? []).length);
});

test("scope note: copied from the catalog, empty when the catalog has none", () => {
  assert.equal(build().meta.scope_note, "");
  const note = "Applies only to covered businesses.";
  assert.equal(build({ catalog: { ...catalog(), scopeNote: note } }).meta.scope_note, note);
  // The shipped catalogs that carry a note pass it through to the report data.
  const notes = {
    ccpa: [/§1798\.140\(d\)/, /§1798\.145/, /cannot be seen in code/],
    soc2: [/only a slice of SOC 2/, /not a SOC 2 report and not a substitute for one/],
    dpdp: [/13 May 2027/, /readiness check/],
  };
  for (const [fw, res] of Object.entries(notes)) {
    if (!listFrameworks().includes(fw)) continue;
    const data = build({ catalog: loadCatalog(fw), findings: [] });
    for (const re of res) assert.match(data.meta.scope_note, re, fw);
  }
});

test("scope note cannot inject HTML", () => {
  const hostile = "</script><img src=x onerror=alert(1)><!-- $& $` $' __REPORT_DATA__ <b>bold</b>";
  const data = build({ catalog: { ...catalog(), scopeNote: hostile } });
  assert.equal(data.meta.scope_note, hostile);
  const html = renderReport(template(), data);
  const { json, before, after } = dataBlock(html);
  assert.ok(!json.includes("<"), "data block contains <");
  assert.deepEqual(JSON.parse(json).meta.scope_note, hostile);
  assert.ok(!(before + after).includes("<img src=x"), "scope note reached the HTML outside the data block");
  assert.ok(!(before + after).includes("<b>bold</b>"));
  assert.equal((html.match(/<\/script>/gi) ?? []).length, (template().match(/<\/script>/gi) ?? []).length);
  // The page puts it in the DOM as text only (h(..., {text: ...}) sets textContent).
  const t = template();
  assert.match(t, /M\.scope_note \? h\("p",\{[^}]*\}, h\("strong",\{text:"[^"]*"\}\), h\("span",\{text:M\.scope_note\}\)\) : null/);
  assert.equal(t.split("M.scope_note").length - 1, 2, "scope_note is used only in the escaped summary line");
});

test("renderReport rejects a template without exactly one placeholder", () => {
  assert.throws(() => renderReport("<html></html>", {}), /placeholder/);
  assert.throws(() => renderReport("__REPORT_DATA__ __REPORT_DATA__", {}), /placeholder/);
});

test("report contains provenance", () => {
  const data = build();
  assert.equal(data.meta.skill_version, "0.3.0");
  assert.equal(data.meta.catalog_version, "gdpr-2026.12");
  assert.equal(data.meta.ruleset_version, "rules-0123456789");
  assert.equal(data.meta.commit, "");
  assert.equal(data.meta.git_dirty, false);
  assert.equal(data.meta.assessed_at, "2026-12-08T14:32:10Z");
  assert.equal(data.meta.framework, "gdpr");
  assert.deepEqual(data.meta.languages, { python: 25 });
  assert.deepEqual(data.scanners.map((s) => [s.name, s.version]).slice(0, 2), [["ast-grep", "0.51.3"], ["semgrep", "-"]]);
  const html = renderReport(template(), data);
  assert.ok(html.includes("not a git repo"), "template renders the no-git case");
});

test("collectProvenance reads skill version and versions", () => {
  const p0 = collectProvenance({ runs: runs(), catalog: catalog() });
  assert.equal(p0.skillVersion, "0.3.0");
  assert.equal(p0.catalogVersion, "gdpr-2026.12");
  assert.equal(typeof p0.rulesetVersion, "string");
  assert.equal(p0.buildToolsRan, true);
  assert.equal(collectProvenance({ runs: [], catalog: catalog() }).buildToolsRan, false);
  assert.match(p0.assessedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/);
  assert.deepEqual(p0.scanners[0], { name: "ast-grep", version: "0.51.3" });
  assert.ok(!("gitSha" in p0) && !("gitDirty" in p0), "git state comes from the profile");
});

test("provenance never runs git in the audited repo", () => {
  for (const f of ["scripts/lib/provenance.mjs", "scripts/report.mjs"]) {
    const src = fs.readFileSync(path.join(SKILL, f), "utf8");
    assert.ok(!/child_process/.test(src), `${f} imports child_process`);
  }
});

test("git state in the report comes from the profile", () => {
  const sha = "9f3c1a7e5b2d48c0a6e1f7d3b9c4825e0a1d6f73";
  const root = tmpRepo();
  const data = build({ root, profile: { ...profile(root), gitSha: sha, gitDirty: true } });
  assert.equal(data.meta.commit, sha);
  assert.equal(data.meta.git_dirty, true);
  const out = workDir(root);
  fs.writeFileSync(path.join(out, ".work", "profile.json"), JSON.stringify({ ...profile(root), gitSha: sha, gitDirty: false }));
  const back = JSON.parse(dataBlock(fs.readFileSync(writeReport({ framework: "gdpr", out, catalog: catalog() }), "utf8")).json);
  assert.equal(back.meta.commit, sha);
  assert.equal(back.meta.git_dirty, false);
});

test("pass citing unreadable source is not a pass", () => {
  const data = build({
    findings: [finding({
      controlId: "GDPR-25", status: "pass", evidenceIds: [],
      evidence: [{ path: "app/missing.py", startLine: 1, endLine: 2 }],
    })],
  });
  assert.match(data.findings[0].evidence[0].snippet, /not available/);
  assert.equal(data.controls.find((c) => c.id === "GDPR-25").status, "unknown");
  const ok = build({
    findings: [finding({
      controlId: "GDPR-25", status: "pass", evidenceIds: [],
      evidence: [{ path: "app/users.py", startLine: 1, endLine: 2 }],
    })],
  });
  assert.equal(ok.controls.find((c) => c.id === "GDPR-25").status, "pass");
});

test("finding ids cannot collide with section ids or object keys", () => {
  const t = template();
  assert.ok(t.includes('id:fid(f.id)'), "finding article ids are prefixed");
  assert.ok(t.includes('"f-body-"+f.id'), "finding body ids are prefixed");
  assert.ok(/var cards = dict\(\);/.test(t) && /var ctrlById = dict\(\);/.test(t), "maps are null-prototype");
  assert.ok(t.includes("function dict(){ return Object.create(null); }"));
  assert.ok(!/\bcards\[location\.hash/.test(t), "hash lookup goes through has()");
  // Run the template's map helpers and hash decoder without a DOM.
  const js = /<script>\n([\s\S]*?)<\/script>/.exec(t)[1];
  const pick = (name) => new RegExp(`function ${name}\\([^)]*\\)\\{[^\\n]*\\}`).exec(js)[0];
  const helpers = new Function(`${pick("dict")}\n${pick("has")}\n${pick("decodeHash")}\nreturn {dict, has, decodeHash};`)();
  const cards = helpers.dict();
  for (const id of ["hasOwnProperty", "summary", "__proto__", "constructor"]) cards[id] = { id };
  assert.equal(cards.hasOwnProperty.id, "hasOwnProperty");
  assert.ok(helpers.has(cards, "__proto__"));
  assert.ok(!helpers.has(helpers.dict(), "toString"));
  assert.equal(helpers.decodeHash("#f-hasOwnProperty"), "hasOwnProperty");
  assert.equal(helpers.decodeHash("#summary"), null);
  assert.equal(helpers.decodeHash("#%E0%A4%A"), null, "bad escapes do not throw");
  // The data itself round-trips such ids.
  const data = build({
    findings: [finding({ id: "hasOwnProperty" }), finding({ id: "summary", controlId: "GDPR-17" })],
  });
  const back = JSON.parse(dataBlock(renderReport(t, data)).json);
  assert.deepEqual(back.findings.map((f) => f.id), ["hasOwnProperty", "summary"]);
});

test("report has disclaimer", () => {
  const data = build();
  assert.equal(data.meta.disclaimer, DISCLAIMER);
  assert.ok(renderReport(template(), data).includes(DISCLAIMER));
});

test("control status is the worst finding status, with caps", () => {
  const data = build();
  const st = Object.fromEntries(data.controls.map((c) => [c.id, c.status]));
  assert.equal(st["GDPR-32"], "fail");
  assert.equal(st["GDPR-17"], "fail");
  assert.equal(st["GDPR-30"], "partial", "org evidence control capped at partial");
  assert.equal(st["GDPR-25"], "unknown", "control without findings is unknown");
  const sev = Object.fromEntries(data.controls.map((c) => [c.id, c.severity]));
  assert.equal(sev["GDPR-32"], "critical");
  assert.equal(sev["GDPR-25"], "medium");
});

test("pass without located evidence is not shown as pass", () => {
  const data = build({
    findings: [finding({ controlId: "GDPR-25", status: "pass", evidence: [], evidenceIds: [] })],
  });
  assert.equal(data.controls.find((c) => c.id === "GDPR-25").status, "unknown");
});

test("evidence joined from scan and read from repo", () => {
  const data = build();
  const f1 = data.findings.find((f) => f.id === "F-001");
  assert.deepEqual(f1.evidence, [{
    path: "app/security.py", start_line: 4, end_line: 4,
    snippet: "    return hashlib.md5(p.encode()).hexdigest()", tool: "ast-grep", rule_id: "weak-hash", role: "evidence",
  }]);
  const f2 = data.findings.find((f) => f.id === "F-002");
  assert.equal(f2.evidence[0].tool, "agent");
  assert.equal(f2.evidence[0].rule_id, "-");
  assert.equal(f2.evidence[0].snippet.split("\n").length, 8, "agent snippets are capped at 8 lines");
  assert.equal(f2.evidence[0].snippet.split("\n")[0], "line 3");
  assert.equal(f2.evidence[0].end_line, 10);
});

test("cited path outside the repo is not read", () => {
  const root = tmpRepo();
  const outside = path.join(path.dirname(root), path.basename(root) + "-secret.txt");
  fs.writeFileSync(outside, "TOP SECRET\n");
  fs.symlinkSync(outside, path.join(root, "link.txt"));
  const data = build({
    root,
    findings: [finding({ evidence: [{ path: "link.txt", startLine: 1, endLine: 1 }], evidenceIds: [] })],
  });
  const snip = data.findings[0].evidence[0].snippet;
  assert.ok(!snip.includes("TOP SECRET"), snip);
  assert.match(snip, /not available/);
});

test("org evidence aggregated and deduplicated", () => {
  const data = build();
  const titles = data.org_evidence.map((o) => o.title);
  assert.deepEqual(titles, ["Erasure request procedure", "Record of processing activities (ROPA)"]);
  assert.deepEqual(data.org_evidence[0].controls, ["GDPR-17", "GDPR-30"]);
});

test("unknown controls listed in limitations", () => {
  const data = build();
  const text = data.limitations.join("\n");
  assert.match(text, /GDPR-25/);
  assert.ok(!/GDPR-32 /.test(text));
  assert.match(text, /semgrep/);
  assert.match(text, /gitleaks/);
  assert.match(text, /eslint[^\n]*declined/);
  assert.ok(!/ast-grep/.test(text));
});

test("build tool consent shown", () => {
  const data = build();
  assert.equal(data.meta.build_tools_ran, true);
  const clippy = data.scanners.find((s) => s.name === "clippy");
  assert.equal(clippy.consent, "user_approved");
  assert.equal(data.scanners.find((s) => s.name === "eslint").consent, "declined");
  assert.match(data.limitations.join("\n"), /clippy[^\n]*user approv/i);
  const html = renderReport(template(), data);
  assert.ok(html.includes("Ran after user consent"));
});

// An id that no catalog will ever have.
const NO_CATALOG = "no-such-framework-zz";
const escapeRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const VALID_LIST = new RegExp(escapeRe(listFrameworks().join(", ")));

test("report file names per framework", () => {
  const frameworks = listFrameworks();
  assert.ok(frameworks.length > 0 && !frameworks.includes(NO_CATALOG));
  const expected = { gdpr: "gdpr-report.html", soc2: "soc2-report.html", dpdp: "dpdp-report.html", ccpa: "ccpa-cpra-report.html", iso27701: "iso27701-report.html", euaiact: "eu-ai-act-report.html" };
  for (const fw of frameworks) {
    assert.equal(reportFileName(fw), expected[fw] ?? `${fw}-report.html`, fw);
  }
  // Frameworks without a catalog are refused, and the message lists every catalog (M4).
  assert.throws(() => reportFileName(NO_CATALOG), (e) => e.message.includes(`valid: ${frameworks.join(", ")}`));
});

function workDir(root) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ca-out-"));
  const work = path.join(out, ".work");
  fs.mkdirSync(work);
  fs.writeFileSync(path.join(work, "profile.json"), JSON.stringify(profile(root)));
  fs.writeFileSync(path.join(work, "evidence.json"), JSON.stringify(evidence()));
  fs.writeFileSync(path.join(work, "runs.json"), JSON.stringify(runs()));
  fs.writeFileSync(path.join(work, "findings.gdpr.json"), JSON.stringify(findings()));
  return out;
}

test("writeReport reads .work and writes the framework report", () => {
  const out = workDir(tmpRepo());
  const file = writeReport({ framework: "gdpr", out, catalog: catalog() });
  assert.equal(file, path.join(out, "gdpr-report.html"));
  const html = fs.readFileSync(file, "utf8");
  const back = JSON.parse(dataBlock(html).json);
  assert.equal(back.findings.length, 3);
  assert.equal(back.meta.framework, "gdpr");
});

test("writeReport rejects invalid findings", () => {
  const out = workDir(tmpRepo());
  const bad = findings();
  delete bad[0].title;
  fs.writeFileSync(path.join(out, ".work", "findings.gdpr.json"), JSON.stringify(bad));
  assert.throws(() => writeReport({ framework: "gdpr", out, catalog: catalog() }), /title/);
});

test("cli usage errors exit 2 and list options", () => {
  const r1 = spawnSync(process.execPath, [REPORT_SCRIPT, "--framework", NO_CATALOG, "--out", os.tmpdir()], { encoding: "utf8" });
  assert.equal(r1.status, 2);
  assert.ok(r1.stderr.includes(`must be one of: ${listFrameworks().join(", ")}\n`), r1.stderr);
  assert.match(r1.stderr, VALID_LIST);
  const r2 = spawnSync(process.execPath, [REPORT_SCRIPT, "--framework", "gdpr"], { encoding: "utf8" });
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /--out/);
  const r3 = spawnSync(process.execPath, [REPORT_SCRIPT, "--framework", "gdpr", "--out", path.join(os.tmpdir(), "nope-ca-x")], { encoding: "utf8" });
  assert.equal(r3.status, 2);
  assert.match(r3.stderr, /\.work/);
});

const realCatalog = path.join(SKILL, "assets", "catalogs", "gdpr.json");
test("cli writes gdpr report", { skip: !fs.existsSync(realCatalog) && "catalog not built yet (Task 4)" }, () => {
  const out = workDir(tmpRepo());
  const r = spawnSync(process.execPath, [REPORT_SCRIPT, "--framework", "gdpr", "--out", out], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(out, "gdpr-report.html")));
});

// ---- final review fixes ----

const AWS_KEY = "AKIAJKLMNPQRSTUVWXY7";
const PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAexample\n-----END RSA PRIVATE KEY-----";

test("C3: secrets never reach the report (gitleaks evidence, agent citations, details)", () => {
  const root = tmpRepo();
  fs.writeFileSync(path.join(root, "app", "config.py"),
    ["import os", "", "DB = os.environ['DB']", `AWS_ACCESS_KEY_ID = "${AWS_KEY}"`, "SECRET = os.environ['S']", ""].join("\n"));
  fs.writeFileSync(path.join(root, "app", "keys.py"), `KEY = """${PRIVATE_KEY}"""\n`);
  fs.writeFileSync(path.join(root, ".env"), "STRIPE=sk_live_abcdefghijklmnop1234\n");
  const ev = [...evidence(), {
    id: "EV-gitleaks01", tool: "gitleaks", ruleId: "aws-access-token", category: "credentials",
    location: { path: "app/config.py", startLine: 4, endLine: 4 },
    message: "Possible hard-coded secret (aws-access-token): AWS key. Value redacted.", snippet: null,
    severity: "high", confidence: "medium", provenance: "scanner",
  }];
  const fs_ = [
    finding(),
    finding({
      id: "F-010", controlId: "GDPR-32", title: "Hard-coded AWS key", evidence: [{ path: "app/config.py", startLine: 4, endLine: 4 }],
      evidenceIds: ["EV-gitleaks01"],
    }),
    // The agent cites the secret line itself, a range that overlaps it, a private key and .env.
    finding({
      id: "F-011", controlId: "GDPR-25", status: "partial", provenance: "source_inspection", evidenceIds: [],
      title: `Key ${AWS_KEY} in config`, explanation: `Found ${AWS_KEY} on line 4.`,
      evidence: [
        { path: "app/config.py", startLine: 3, endLine: 5 },
        { path: "app/keys.py", startLine: 1, endLine: 3 },
        { path: ".env", startLine: 1, endLine: 1 },
      ],
      missingOrgEvidence: [`Rotation record for ${AWS_KEY}`],
    }),
  ];
  const r = runs().map((x) => (x.name === "semgrep" ? { ...x, detail: `error near: aws = "${AWS_KEY}"` } : x));
  const data = buildReportData({ catalog: catalog(), findings: fs_, evidence: ev, profile: profile(root), runs: r, prov: prov() });
  const html = renderReport(template(), data);
  assert.ok(!html.includes(AWS_KEY), "AWS key in report");
  assert.ok(!/BEGIN [A-Z ]*PRIVATE KEY/.test(html), "private key in report");
  assert.ok(!html.includes("sk_live_abcdefghijklmnop1234"), ".env value in report");
  const f10 = data.findings.find((f) => f.id === "F-010");
  assert.equal(f10.evidence[0].snippet, "[redacted: possible secret]");
  const f11 = data.findings.find((f) => f.id === "F-011");
  assert.equal(f11.evidence.find((e) => e.path === "app/config.py").snippet, "[redacted: possible secret]");
  assert.equal(f11.evidence.find((e) => e.path === ".env").snippet, "[redacted: possible secret]");
  // Non-secret source still renders.
  assert.match(data.findings.find((f) => f.id === "F-001").evidence[0].snippet, /hashlib\.md5/);
});

test("M2: report meta.repo is the directory name, not the absolute path", () => {
  const root = tmpRepo();
  const data = build({ root });
  assert.equal(data.meta.repo, path.basename(root));
  assert.ok(!JSON.stringify(data).includes(path.dirname(root) + path.sep), "absolute root path in report data");
});

test("M4: report accepts only frameworks that have a catalog", () => {
  const r = spawnSync(process.execPath, [REPORT_SCRIPT, "--framework", NO_CATALOG, "--out", os.tmpdir()], { encoding: "utf8" });
  assert.equal(r.status, 2);
  // The options offered are exactly the catalogs, in the usage line too.
  assert.ok(r.stderr.includes(`must be one of: ${listFrameworks().join(", ")}\n`), r.stderr);
  assert.ok(r.stderr.includes(`--framework <${listFrameworks().join("|")}>`), r.stderr);
  assert.ok(!r.stderr.includes(NO_CATALOG + "|") && !r.stderr.includes("|" + NO_CATALOG));
  assert.equal(reportFileName("gdpr"), "gdpr-report.html");
});

test("M12: the disclaimer is static text in <noscript> and in the footer", () => {
  const t = template();
  const noscript = /<noscript>([\s\S]*?)<\/noscript>/.exec(t)?.[1] ?? "";
  assert.ok(noscript.includes(DISCLAIMER), "noscript has no disclaimer");
  const staticFooter = /<footer[^>]*>([\s\S]*?)<\/footer>/.exec(t.replace(/<script[\s\S]*?<\/script>/g, ""))?.[1] ?? "";
  assert.ok(staticFooter.includes(DISCLAIMER), "no static footer with the disclaimer");
});

test("AI SDK context gets its own heading; mixed context keeps the generic one", async () => {
  const { contextHeading, describeMatches, GENERIC_CONTEXT_HEADING } = await import("../skills/compliance-auditor/scripts/lib/rules.mjs");
  assert.equal(contextHeading(["ai-sdk", "ai-sdk"]), "AI SDK calls found (not violations)");
  assert.equal(contextHeading(["ai-sdk", "tracker-sdk"]), GENERIC_CONTEXT_HEADING);
  const at = (p, n) => ({ path: p, startLine: n, endLine: n });
  const inference = { ruleId: "ai-without-disclosure", location: null, message: "Heuristic inference: no disclosure. AI SDKs: a.py:1" };
  const sdk = { ruleId: "ai-sdk", location: at("a.py", 1), message: "AI model SDK in use (record it in the AI system inventory)" };
  const text = describeMatches({ when: { check: "ai-without-disclosure" } }, [inference], [sdk]);
  assert.match(text, /AI SDKs: see below\./);
  assert.match(text, /AI SDK calls found \(listed as context, not violations\):\n- a\.py:1: AI model SDK in use/);
});
