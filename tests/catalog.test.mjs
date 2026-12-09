import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, listFrameworks, validateCatalog, MAX_SCOPE_NOTE } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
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
  assert.equal(c.version, "gdpr-2026.12.2");
  assert.equal(c.controls.length, 8);
  assert.equal(new Set(c.controls.map((x) => x.id)).size, 8);
  assert.equal(c.controls.find((x) => x.id === "GDPR-6").assessment, "organizational");
  assert.equal(c.controls.find((x) => x.id === "GDPR-30").orgEvidenceRequired, true);
});

test("all catalogs valid", () => {
  const checks = ruleChecks();
  checks.add("no-erasure-endpoint"); // derived by the ast-grep adapter, no YAML
  checks.add("tracker-without-gpc"); // derived by the ast-grep adapter, no YAML
  checks.add("ai-without-disclosure"); // derived by the ast-grep adapter, no YAML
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

test("GDPR-17 erasure inference is partial and a manual erasure process is named", () => {
  const c = loadCatalog("gdpr").controls.find((x) => x.id === "GDPR-17");
  assert.deepEqual(c.rules, [{ when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true }]);
  assert.match(c.summary, /documented manual or admin erasure process .* can satisfy the right/);
  assert.match(c.summary, /needs organizational evidence/);
  assert.ok(c.agentQuestions.some((q) => /documented manual process.*missingOrgEvidence/.test(q)));
  assert.ok(c.agentQuestions.length <= 5);
  // GDPR-32 pii-log is a name-based heuristic, not a code-proven gap: partial and not overridable, as in DPDP, CCPA and SOC 2.
  const c32 = loadCatalog("gdpr").controls.find((x) => x.id === "GDPR-32");
  assert.deepEqual(c32.rules.find((r) => r.when.check === "pii-log"),
    { when: { check: "pii-log" }, status: "partial", severity: "medium" });
  // the code-proven gaps in the same control stay non-overridable fails
  for (const k of ["weak-hash", "sql-concat"]) {
    const r = c32.rules.find((x) => x.when.check === k);
    assert.equal(r.status, "fail", k);
    assert.ok(!r.overridable, k);
  }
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
  assert.deepEqual(c17.scannerCovers[0], { when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true });
});

test("scopeNote is an optional non-empty string of bounded length", () => {
  assert.deepEqual(validateCatalog(minimal()), []);
  assert.deepEqual(validateCatalog({ ...minimal(), scopeNote: "Covers only businesses that meet the thresholds." }), []);
  for (const bad of ["", 3, null, ["x"], { text: "x" }, "x".repeat(MAX_SCOPE_NOTE + 1)]) {
    const errs = validateCatalog({ ...minimal(), scopeNote: bad });
    assert.ok(errs.some((e) => e.startsWith("$.scopeNote")), JSON.stringify(bad));
  }
  // The cap leaves room to edit the shipped notes (SOC 2's was 597 of a former 600).
  assert.equal(MAX_SCOPE_NOTE, 800);
  for (const fw of listFrameworks()) {
    const note = loadCatalog(fw).scopeNote ?? "";
    assert.ok(note.length <= MAX_SCOPE_NOTE - 150, `${fw} scopeNote is ${note.length} chars; leave headroom`);
  }
  // Other unknown top-level keys are still rejected.
  assert.ok(validateCatalog({ ...minimal(), scopenote: "x" }).some((e) => e.includes("scopenote")));
});

test("catalogs whose scope a code audit cannot settle carry a scope note", () => {
  for (const fw of ["ccpa", "soc2", "dpdp", "iso27701", "euaiact"]) {
    if (!listFrameworks().includes(fw)) continue;
    const c = loadCatalog(fw);
    assert.equal(typeof c.scopeNote, "string", fw);
    assert.doesNotMatch(c.scopeNote, /[<>]/, `${fw}: scope note is plain text`);
  }
  const r = spawnSync(process.execPath, [script, "--framework", "soc2"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).scopeNote, loadCatalog("soc2").scopeNote, "controls.mjs prints the scope note");
  const g = spawnSync(process.execPath, [script, "--framework", "gdpr"], { encoding: "utf8" });
  assert.ok(!("scopeNote" in JSON.parse(g.stdout)), "no scopeNote key when the catalog has none");
});

test("GDPR-32 lists the category its sql-concat rule matches", () => {
  const c = loadCatalog("gdpr").controls.find((x) => x.id === "GDPR-32");
  assert.ok(c.evidenceCategories.includes("database_access"));
});
