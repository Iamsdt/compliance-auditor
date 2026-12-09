import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, validateCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { EVIDENCE_CATEGORY } from "../skills/compliance-auditor/scripts/lib/schema.mjs";
import { SCANNER_CATEGORIES } from "../skills/compliance-auditor/scripts/lib/rules.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const skill = path.join(here, "..", "skills", "compliance-auditor");
const script = path.join(skill, "scripts", "controls.mjs");

const ACT_URL = "https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf";

// `check:` values from the top-level `metadata:` block of each ast-grep rule YAML.
function astGrepChecks() {
  const found = new Set();
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.ya?ml$/.test(e.name)) {
        let top = null;
        for (const line of fs.readFileSync(full, "utf8").split("\n")) {
          if (/^\s*(#|$)/.test(line)) continue;
          const key = line.match(/^([A-Za-z_][\w-]*):/);
          if (key) { top = key[1]; continue; }
          const m = top === "metadata" && line.match(/^\s+check:\s*["']?([\w-]+)["']?\s*(#.*)?$/);
          if (m) found.add(m[1]);
        }
      }
    }
  };
  walk(path.join(skill, "assets", "ast-grep", "rules"));
  found.add("no-erasure-endpoint"); // derived check, emitted by scan.mjs
  return found;
}

const catalog = loadCatalog("dpdp");

test("dpdp catalog loads and passes the validator", () => {
  assert.equal(catalog.framework, "dpdp");
  assert.equal(catalog.version, "dpdp-2026.12.1");
  assert.deepEqual(validateCatalog(catalog), []);
  assert.equal(catalog.controls.length, 13);
});

test("dpdp control ids, references and urls", () => {
  const ids = catalog.controls.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(ids, [
    "DPDP-4", "DPDP-5", "DPDP-6", "DPDP-8.2", "DPDP-8.5", "DPDP-8.6", "DPDP-8.7",
    "DPDP-9", "DPDP-10", "DPDP-11", "DPDP-12", "DPDP-13", "DPDP-14",
  ]);
  for (const c of catalog.controls) {
    assert.match(c.id, /^DPDP-\d+(\.\d+)?$/, c.id);
    // The id's section number must appear in the cited reference.
    const [major, minor] = c.id.slice("DPDP-".length).split(".");
    assert.match(c.reference, new RegExp(`(^|\\s)s\\.${major}(\\(|;|,|$)`), `${c.id}: reference "${c.reference}" does not cite s.${major}`);
    if (minor) assert.ok(c.reference.includes(`(${minor})`), `${c.id}: reference "${c.reference}" does not cite sub-section (${minor})`);
    assert.equal(c.referenceUrl, ACT_URL, c.id);
    assert.match(c.summary, /13 May 2027/, `${c.id}: summary must state when it applies`);
    for (const cat of c.evidenceCategories) assert.ok(EVIDENCE_CATEGORY.includes(cat), `${c.id} ${cat}`);
  }
});

test("dpdp agent controls have 2-5 concrete questions", () => {
  for (const c of catalog.controls.filter((x) => x.assessment === "agent")) {
    assert.ok(c.agentQuestions.length >= 2 && c.agentQuestions.length <= 5, c.id);
    for (const q of c.agentQuestions) assert.ok(q.endsWith("?"), `${c.id}: "${q}"`);
  }
});

test("dpdp rule-backed controls use checks and categories that exist", () => {
  const checks = astGrepChecks();
  const scannerCats = new Set(Object.values(SCANNER_CATEGORIES).flat());
  for (const c of catalog.controls) {
    for (const r of c.rules) {
      assert.notEqual(r.status, "pass", c.id);
      if (r.when.check) assert.ok(checks.has(r.when.check), `${c.id}: unknown check "${r.when.check}"`);
      if (r.when.category) assert.ok(scannerCats.has(r.when.category), `${c.id}: no scanner emits "${r.when.category}"`);
    }
  }
  const ruleKeys = (id) => catalog.controls.find((c) => c.id === id).rules.map((r) => r.when.check ?? r.when.category);
  assert.deepEqual(ruleKeys("DPDP-8.5").sort(), ["credentials", "dependencies", "pii-log", "sql-concat", "weak-hash"]);
  const erasure = catalog.controls.find((c) => c.id === "DPDP-12").rules;
  // partial, not fail: s.12(3) and Rule 14(1) let the fiduciary publish any means (email, support desk).
  assert.deepEqual(erasure, [{ when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true }]);
  // Only the erasure rule may be replaced by an agent judgment, following the GDPR-17 precedent.
  const overridable = catalog.controls.flatMap((c) => c.rules.filter((r) => r.overridable).map(() => c.id));
  assert.deepEqual(overridable, ["DPDP-12"]);
});

test("dpdp organizational controls require org evidence and ask no code questions", () => {
  const org = catalog.controls.filter((c) => c.assessment === "organizational");
  assert.deepEqual(org.map((c) => c.id), ["DPDP-4", "DPDP-8.2", "DPDP-10"]);
  for (const c of org) {
    assert.equal(c.orgEvidenceRequired, true, c.id);
    assert.deepEqual(c.agentQuestions, [], c.id);
    assert.deepEqual(c.rules, [], c.id);
  }
});

test("controls.mjs prints dpdp agent controls and hides organizational ones without --all", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "dpdp"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const ids = JSON.parse(r.stdout).controls.map((c) => c.id);
  assert.ok(ids.includes("DPDP-12") && ids.includes("DPDP-8.5"));
  assert.ok(!ids.includes("DPDP-10") && !ids.includes("DPDP-8.2"));
  const all = spawnSync(process.execPath, [script, "--framework", "dpdp", "--all"], { encoding: "utf8" });
  assert.equal(all.status, 0, all.stderr);
  assert.equal(JSON.parse(all.stdout).controls.length, 13);
});

test("dpdp legal-review fixes: s.5(2) existing users, s.5(3)/6(3) language, Third Schedule, S.O. 5458(E)", () => {
  const byId = (id) => catalog.controls.find((c) => c.id === id);
  const c5 = byId("DPDP-5");
  assert.equal(c5.reference, "s.5(1)-(3); Rule 3");
  assert.match(c5.summary, /consented before the Act took effect must also be sent such a notice as soon as reasonably practicable/);
  assert.match(c5.summary, /option to read the notice in English or in any of the languages listed in the Eighth Schedule/);
  assert.ok(c5.agentQuestions.some((q) => /signed up before 13 May 2027/.test(q)));
  assert.match(c5.remediation, /Send the notice once to existing users/);
  const c6 = byId("DPDP-6");
  assert.match(c6.reference, /6\(3\)/);
  assert.ok(c6.agentQuestions.some((q) => /Data Protection Officer/.test(q)));
  assert.match(byId("DPDP-8.7").summary, /at least 2 crore registered users.*at least 50 lakh/);
  assert.match(byId("DPDP-8.7").summary, /access the account or stored tokens/);
  assert.match(byId("DPDP-9").reference, /S\.O\. 5458\(E\)/);
  assert.match(byId("DPDP-9").summary, /harm their well-being.*person with disability who has a lawful guardian \(Rule 11\)/);
  assert.match(byId("DPDP-10").reference, /S\.O\. 5458\(E\)/);
  assert.match(byId("DPDP-10").summary, /Impact Assessment and data audit/);
  assert.match(catalog.scopeNote, /G\.S\.R\. 843\(E\).*G\.S\.R\. 846\(E\).*14 November/);
  const c4 = byId("DPDP-4");
  assert.equal(c4.reference, "s.4, s.7");
  assert.equal(c4.orgEvidenceRequired, true);
  const c12 = byId("DPDP-12");
  assert.match(c12.summary, /documented manual or admin erasure process .* can satisfy the right/);
  assert.match(c12.summary, /needs organizational evidence/);
  assert.ok(c12.agentQuestions.some((q) => /documented manual process.*missingOrgEvidence/.test(q)));
});
