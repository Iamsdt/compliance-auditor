import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, listFrameworks, validateCatalog, MAX_SCOPE_NOTE } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { SCANNER_CATEGORIES } from "../skills/compliance-auditor/scripts/lib/rules.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const skill = path.join(here, "..", "skills", "compliance-auditor");
const script = path.join(skill, "scripts", "controls.mjs");
const ISO_URL = "https://www.iso.org/standard/85819.html";

// check -> category, from the top-level metadata block of each ast-grep rule YAML.
function ruleChecks() {
  // Derived by the ast-grep scanner, no YAML.
  const found = new Map([["no-erasure-endpoint", "data_subject_rights"], ["tracker-without-gpc", "consent"]]);
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.ya?ml$/.test(e.name)) {
        let top = null, check = null, category = null;
        for (const line of fs.readFileSync(full, "utf8").split("\n")) {
          if (/^\s*(#|$)/.test(line)) continue;
          const key = line.match(/^([A-Za-z_][\w-]*):/);
          if (key) { top = key[1]; continue; }
          if (top !== "metadata") continue;
          const m = line.match(/^\s+(check|category):\s*["']?([\w-]+)["']?\s*(#.*)?$/);
          if (m && m[1] === "check") check = m[2];
          if (m && m[1] === "category") category = m[2];
        }
        if (check) found.set(check, category);
      }
    }
  };
  walk(path.join(skill, "assets", "ast-grep", "rules"));
  return found;
}

const catalog = loadCatalog("iso27701");
const byId = (id) => catalog.controls.find((c) => c.id === id);
const rule = (id, key) => byId(id).rules.find((r) => (r.when.check ?? r.when.category) === key);
// Annex A control numbers of ISO/IEC 27701:2025: Table A.1 (controller, A.1.2.2-A.1.5.5),
// Table A.2 (processor, A.2.2.2-A.2.5.9) and Table A.3 (both roles, A.3.3-A.3.31).
const ANNEX_A = /^(A\.1\.2\.[2-9]|A\.1\.3\.([2-9]|1[01])|A\.1\.4\.([2-9]|10)|A\.1\.5\.[2-5]|A\.2\.2\.[2-7]|A\.2\.3\.2|A\.2\.4\.[2-4]|A\.2\.5\.[2-9]|A\.3\.([3-9]|[12]\d|3[01]))$/;

test("iso27701 catalog loads and validates", () => {
  assert.ok(listFrameworks().includes("iso27701"));
  assert.equal(catalog.framework, "iso27701");
  assert.equal(catalog.version, "iso27701-2026.12.1");
  assert.deepEqual(validateCatalog(catalog), []);
  assert.ok(catalog.controls.length >= 12 && catalog.controls.length <= 16, `${catalog.controls.length} controls`);
  assert.equal(new Set(catalog.controls.map((c) => c.id)).size, catalog.controls.length);
});

test("control ids name the first Annex A control of their reference", () => {
  for (const c of catalog.controls) {
    assert.match(c.id, /^ISO27701-A\.[123]\./, c.id);
    assert.equal(c.referenceUrl, ISO_URL, c.id);
    const refs = c.reference.split(/,\s*/);
    for (const r of refs) assert.match(r, ANNEX_A, `${c.id}: "${r}" is not an ISO/IEC 27701:2025 Annex A control`);
    assert.equal(c.id, `ISO27701-${refs[0]}`, `${c.id} vs ${c.reference}`);
    assert.ok(c.title && c.summary && c.remediation, c.id);
  }
  // No Annex A control is claimed by two catalog controls.
  const all = catalog.controls.flatMap((c) => c.reference.split(/,\s*/));
  assert.equal(new Set(all).size, all.length);
});

test("rule-backed controls use checks and categories that exist and list their category", () => {
  const checks = ruleChecks();
  const categories = new Set(Object.values(SCANNER_CATEGORIES).flat());
  for (const c of catalog.controls) {
    for (const r of c.rules) {
      if (r.when.check) assert.ok(checks.has(r.when.check), `${c.id}: unknown check ${r.when.check}`);
      if (r.when.category) assert.ok(categories.has(r.when.category), `${c.id}: no scanner emits ${r.when.category}`);
      const cat = r.when.category ?? checks.get(r.when.check);
      assert.ok(c.evidenceCategories.includes(cat), `${c.id}: ${r.when.check ?? cat} emits ${cat}, not listed`);
      assert.notEqual(r.status, "pass", c.id);
    }
  }
});

test("statuses follow the project rules: fail only for code-proven gaps", () => {
  assert.deepEqual(rule("ISO27701-A.3.26", "weak-hash"), { when: { check: "weak-hash" }, status: "fail", severity: "high" });
  assert.deepEqual(rule("ISO27701-A.3.27", "sql-concat"), { when: { check: "sql-concat" }, status: "fail", severity: "high" });
  assert.deepEqual(rule("ISO27701-A.3.8", "credentials"), { when: { category: "credentials" }, status: "fail", severity: "critical" });
  assert.deepEqual(rule("ISO27701-A.3.27", "dependencies"), { when: { category: "dependencies" }, status: "partial", severity: "medium" });
  // pii-log is a name-based heuristic: partial and never overridable, as in every catalog.
  assert.deepEqual(rule("ISO27701-A.3.25", "pii-log"), { when: { check: "pii-log" }, status: "partial", severity: "medium", overridable: false });
  // Erasure inference: partial and overridable, as in GDPR-17, DPDP-12 and CCPA-1798.105.
  assert.deepEqual(byId("ISO27701-A.1.3.7").rules,
    [{ when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true }]);
  // TLS verification off: fail but overridable when only in tests, as in SOC2-CC6.7.
  assert.deepEqual(byId("ISO27701-A.1.4.10").rules,
    [{ when: { check: "tls-verify-disabled" }, status: "fail", severity: "high", overridable: true }]);
  assert.ok(byId("ISO27701-A.1.4.10").agentQuestions.some((q) => /tls-verify-disabled matches .* only in tests.*never runs against production/.test(q)));
  // Each scanner check decides one control only.
  const keys = catalog.controls.flatMap((c) => c.rules.map((r) => r.when.check ?? r.when.category));
  assert.equal(new Set(keys).size, keys.length);
  // GPC is a US opt-out signal; ISO/IEC 27701 does not ask for it.
  assert.ok(!keys.includes("tracker-without-gpc"));
});

test("erasure control names the manual process and asks for org evidence", () => {
  const c = byId("ISO27701-A.1.3.7");
  assert.match(c.summary, /documented manual or admin erasure process .* can satisfy the control/);
  assert.match(c.summary, /needs organizational evidence/);
  assert.ok(c.agentQuestions.some((q) => /documented manual process.*missingOrgEvidence/.test(q)));
});

test("organizational controls require org evidence and ask no code questions", () => {
  const org = catalog.controls.filter((c) => c.assessment === "organizational");
  assert.deepEqual(org.map((c) => c.id).sort(),
    ["ISO27701-A.1.2.2", "ISO27701-A.1.2.7", "ISO27701-A.1.2.9", "ISO27701-A.3.11"]);
  for (const c of org) {
    assert.equal(c.orgEvidenceRequired, true, c.id);
    assert.deepEqual(c.agentQuestions, [], c.id);
    assert.deepEqual(c.rules, [], c.id);
  }
  for (const c of catalog.controls.filter((x) => x.assessment === "agent")) {
    assert.ok(c.agentQuestions.length >= 2 && c.agentQuestions.length <= 5, c.id);
  }
  for (const id of ["ISO27701-A.1.3.3", "ISO27701-A.1.5.2"]) assert.equal(byId(id).orgEvidenceRequired, true, id);
});

test("scope note says this is not a certification audit and the role cannot be seen in code", () => {
  const n = catalog.scopeNote;
  assert.ok(n.length <= MAX_SCOPE_NOTE - 150, `${n.length} chars`);
  assert.doesNotMatch(n, /[<>]/);
  assert.match(n, /ISO\/IEC 27701:2025/);
  assert.match(n, /not that audit/);
  assert.match(n, /PII controller \(Table A\.1\), PII processor \(Table A\.2\) or both cannot be seen in code/);
  assert.match(n, /pass means only that the repository shows no gap/);
});

test("no compliance verdict words in catalog text", () => {
  assert.doesNotMatch(JSON.stringify(catalog), /\b(compliant|certified)\b/i);
});

test("controls.mjs prints iso27701 agent controls only, and all with --all", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "iso27701"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  const ids = out.controls.map((c) => c.id);
  assert.ok(ids.includes("ISO27701-A.1.3.7") && ids.includes("ISO27701-A.3.25"));
  assert.ok(!ids.includes("ISO27701-A.1.2.9"));
  assert.equal(out.scopeNote, catalog.scopeNote);
  const all = spawnSync(process.execPath, [script, "--framework", "iso27701", "--all"], { encoding: "utf8" });
  assert.equal(all.status, 0, all.stderr);
  assert.equal(JSON.parse(all.stdout).controls.length, catalog.controls.length);
});
