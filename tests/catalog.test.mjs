import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, listFrameworks, validateCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { EVIDENCE_CATEGORY } from "../skills/compliance-auditor/scripts/lib/schema.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const skill = path.join(here, "..", "skills", "compliance-auditor");
const script = path.join(skill, "scripts", "controls.mjs");

// Collect `check:` from the top-level `metadata:` block of each rule YAML only.
function ruleChecks() {
  const found = new Set();
  const walk = (dir) => {
    if (!fs.existsSync(dir)) return;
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
  return found;
}

test("gdpr catalog loads", () => {
  const c = loadCatalog("gdpr");
  assert.equal(c.framework, "gdpr");
  assert.equal(c.version, "gdpr-2026.12");
  assert.equal(c.controls.length, 8);
  assert.equal(new Set(c.controls.map((x) => x.id)).size, 8);
  assert.equal(c.controls.find((x) => x.id === "GDPR-6").assessment, "organizational");
  assert.equal(c.controls.find((x) => x.id === "GDPR-30").orgEvidenceRequired, true);
});

test("all catalogs valid", () => {
  const checks = ruleChecks();
  checks.add("no-erasure-endpoint"); // derived, the only non-ast-grep check
  assert.ok(listFrameworks().includes("gdpr"));
  for (const fw of listFrameworks()) {
    const c = loadCatalog(fw);
    assert.deepEqual(validateCatalog(c), [], fw);
    for (const ctl of c.controls) {
      assert.ok(ctl.referenceUrl.startsWith("https://"), ctl.id);
      for (const cat of ctl.evidenceCategories) assert.ok(EVIDENCE_CATEGORY.includes(cat), `${ctl.id} ${cat}`);
      if (ctl.assessment === "agent") assert.ok(ctl.agentQuestions.length >= 2 && ctl.agentQuestions.length <= 5, ctl.id);
      for (const r of ctl.rules) {
        if (r.when.category) assert.ok(EVIDENCE_CATEGORY.includes(r.when.category), `${ctl.id} category`);
        if (r.when.check) assert.ok(checks.has(r.when.check), `${ctl.id}: no ast-grep rule with check "${r.when.check}"`);
      }
    }
  }
});

test("validateCatalog reports bad input", () => {
  const errs = validateCatalog({ framework: "x", controls: [{ id: 1 }] });
  assert.ok(errs.length > 0 && errs.every((e) => e.startsWith("$")));
});

test("unknown framework lists options", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "nope"], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /gdpr/);
  assert.throws(() => loadCatalog("nope"), /gdpr/);
});

test("controls.mjs prints agent controls with questions", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "gdpr"], { encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /GDPR-17/);
  assert.doesNotMatch(r.stdout, /GDPR-6\b/);
});

const minimal = () => ({
  framework: "x", title: "X", version: "1",
  controls: [{
    id: "X-1", title: "t", reference: "r", referenceUrl: "https://example.org", summary: "s",
    evidenceCategories: [], assessment: "scanner", orgEvidenceRequired: false, agentQuestions: [],
    rules: [{ when: { check: "c" }, status: "fail", severity: "high" }], remediation: "r", defaultSeverity: "low",
  }],
});

test("rule overridable is optional boolean", () => {
  assert.deepEqual(validateCatalog(minimal()), []);
  const ok = minimal(); ok.controls[0].rules[0].overridable = true;
  assert.deepEqual(validateCatalog(ok), []);
  const bad = minimal(); bad.controls[0].rules[0].overridable = "yes";
  assert.ok(validateCatalog(bad).some((e) => e.includes("overridable")));
  const gdpr = loadCatalog("gdpr").controls.find((c) => c.id === "GDPR-17");
  assert.equal(gdpr.rules[0].overridable, true);
});

test("rules may not have status pass", () => {
  const c = minimal(); c.controls[0].rules[0].status = "pass";
  assert.ok(validateCatalog(c).some((e) => e.includes("pass")));
});

test("catalog needs at least one control", () => {
  const c = minimal(); c.controls = [];
  assert.ok(validateCatalog(c).some((e) => e.includes("controls")));
});

test("loadCatalog requires framework to match file name", () => {
  const file = path.join(skill, "assets", "catalogs", "zz-mismatch.json");
  fs.writeFileSync(file, JSON.stringify(minimal()));
  try { assert.throws(() => loadCatalog("zz-mismatch"), /must match the file name/); }
  finally { fs.rmSync(file); }
});

test("controls.mjs reports scannerCovers, referenceUrl and remediation", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "gdpr"], { encoding: "utf8" });
  const out = JSON.parse(r.stdout);
  const c17 = out.controls.find((c) => c.id === "GDPR-17");
  assert.ok(c17.referenceUrl.startsWith("https://") && c17.remediation);
  assert.deepEqual(c17.scannerCovers[0], { when: { check: "no-erasure-endpoint" }, status: "fail", severity: "high", overridable: true });
});
