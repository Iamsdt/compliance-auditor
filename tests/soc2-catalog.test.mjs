import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, validateCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { SCANNER_CATEGORIES } from "../skills/compliance-auditor/scripts/lib/rules.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const skill = path.join(here, "..", "skills", "compliance-auditor");
const script = path.join(skill, "scripts", "controls.mjs");
const TSC_URL = "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022";

// `check:` values from the top-level metadata block of each ast-grep rule YAML.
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
  found.add("no-erasure-endpoint"); // derived by astgrep.mjs, not a YAML rule
  return found;
}

const catalog = loadCatalog("soc2");
const byId = (id) => catalog.controls.find((c) => c.id === id);
// Criterion ids that exist in the 2017 TSC (CC1.1-CC9.2, A1.1-A1.3, C1.1-C1.2, PI1.1-PI1.5, P1.1-P8.1).
const CRITERION = /^(CC[1-9]\.[1-9]|A1\.[1-3]|C1\.[12]|PI1\.[1-5]|P[1-8]\.[1-9])$/;

test("soc2 catalog is valid", () => {
  assert.equal(catalog.framework, "soc2");
  assert.equal(catalog.version, "soc2-2026.12.2");
  assert.deepEqual(validateCatalog(catalog), []);
  assert.ok(catalog.controls.length >= 8 && catalog.controls.length <= 14, `${catalog.controls.length} controls`);
});

test("every control id, reference and url is well formed", () => {
  for (const c of catalog.controls) {
    assert.match(c.id, /^SOC2-/, c.id);
    assert.equal(c.referenceUrl, TSC_URL, c.id);
    const refs = c.reference.split(/,\s*/).flatMap((r) => r.split("-"));
    for (const r of refs) assert.match(r, CRITERION, `${c.id}: "${r}" is not a TSC criterion id`);
    // The id names a criterion of its reference (or a series, like CC1 for CC1.1-CC1.5).
    const head = c.id.slice("SOC2-".length).split("-")[0];
    assert.ok(refs.some((r) => r === head || r.startsWith(`${head}.`)), `${c.id} vs ${c.reference}`);
  }
});

test("security common criteria with code evidence are present", () => {
  for (const id of ["SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC6.7", "SOC2-CC6.8", "SOC2-CC7.1", "SOC2-CC7.2", "SOC2-CC8.1"]) {
    const c = byId(id);
    assert.ok(c, id);
    assert.equal(c.assessment, "agent", id);
    assert.ok(c.agentQuestions.length >= 2 && c.agentQuestions.length <= 5, id);
  }
});

test("organizational controls require org evidence and ask no code questions", () => {
  const org = catalog.controls.filter((c) => c.assessment === "organizational");
  assert.deepEqual(org.map((c) => c.id).sort(),
    ["SOC2-A1.1-A1.3", "SOC2-CC1-CC5", "SOC2-CC6.2-CC6.3", "SOC2-CC7.3-CC7.5", "SOC2-CC9.2"]);
  for (const c of org) {
    assert.equal(c.orgEvidenceRequired, true, c.id);
    assert.deepEqual(c.agentQuestions, [], c.id);
    assert.deepEqual(c.rules, [], c.id);
  }
  // Required reviews and branch protection live on the code host, not in the repo.
  assert.equal(byId("SOC2-CC8.1").orgEvidenceRequired, true);
});

test("rule-backed controls reference checks and categories that exist", () => {
  const checks = astGrepChecks();
  const produced = new Set(Object.values(SCANNER_CATEGORIES).flat());
  for (const c of catalog.controls) {
    for (const r of c.rules) {
      if (r.when.check) assert.ok(checks.has(r.when.check), `${c.id}: no check "${r.when.check}"`);
      if (r.when.category) assert.ok(produced.has(r.when.category), `${c.id}: no scanner produces "${r.when.category}"`);
      assert.notEqual(r.status, "pass", c.id);
    }
  }
  const rule = (id, key) => byId(id).rules.find((r) => (r.when.check ?? r.when.category) === key);
  assert.equal(rule("SOC2-CC6.1", "weak-hash").status, "fail");
  assert.equal(rule("SOC2-CC6.1", "sql-concat").status, "fail");
  assert.equal(rule("SOC2-CC6.1", "credentials").severity, "critical");
  assert.equal(rule("SOC2-CC7.1", "dependencies").status, "partial");
  assert.equal(rule("SOC2-CC6.1", "pii-log").status, "partial");
  assert.ok(!rule("SOC2-CC6.1", "pii-log").overridable, "pii-log is not overridable");
  assert.equal(rule("SOC2-C1.1", "pii-log"), undefined, "C1.1 has no pii-log rule");
  assert.deepEqual(rule("SOC2-CC6.7", "tls-verify-disabled"), { when: { check: "tls-verify-disabled" }, status: "fail", severity: "high", overridable: true });
  assert.ok(byId("SOC2-CC6.7").agentQuestions.some((q) => /tls-verify-disabled matches .* only in tests.*never runs against production/.test(q)), "CC6.7 asks whether matches are test-only");
});

test("CC8.1 without CI in the repo is unknown with org evidence, not fail", () => {
  const c = byId("SOC2-CC8.1");
  assert.equal(c.orgEvidenceRequired, true);
  assert.match(c.summary, /no CI configuration, judge this control unknown/);
  assert.match(c.summary, /do not mark it fail/);
  assert.match(catalog.scopeNote, /not a SOC 2 report and not a substitute for one/);
});

test("catalog says a code audit is only a slice and is not a SOC 2 report", () => {
  const s = byId("SOC2-CC1-CC5").summary;
  assert.match(s, /only a small slice of SOC 2/);
  assert.match(s, /cannot produce or replace a SOC 2 report/);
  for (const id of ["SOC2-A1.1-A1.3", "SOC2-C1.1", "SOC2-C1.2"]) assert.match(byId(id).summary, /only when the \w+ category is in scope/, id);
});

test("a control covering several criteria is named first-last of its range", () => {
  for (const c of catalog.controls) {
    const refs = c.reference.split(/,\s*/);
    if (refs.length < 2) {
      assert.equal(c.id, `SOC2-${refs[0]}`, c.id);
      continue;
    }
    const [first, last] = [refs[0], refs.at(-1)].map((r) => r.split("-"));
    const prefix = (r) => r.split(".")[0];
    // CC1.1-CC5.3 style series group (SOC2-CC1-CC5) or first-last criterion (SOC2-CC7.3-CC7.5).
    const series = `SOC2-${prefix(first[0])}-${prefix(last.at(-1))}`;
    const range = `SOC2-${first[0]}-${last.at(-1)}`;
    assert.ok(c.id === range || c.id === series, `${c.id} vs ${c.reference}`);
  }
  for (const old of ["SOC2-CC6.2", "SOC2-CC7.4", "SOC2-A1.2"]) assert.equal(byId(old), undefined, old);
});

test("scope note says what a pass means and lists what is never assessed", () => {
  const n = catalog.scopeNote;
  assert.match(n, /only a licensed CPA firm can issue a SOC 2 report/);
  assert.match(n, /designed and, for a Type 2 report, how they operated over a period/);
  assert.match(n, /does not mean the criterion is met/);
  for (const id of ["CC6.4", "CC6.5", "CC9.1", "PI1", "P1-P8"]) assert.ok(n.includes(id), id);
  for (const id of ["CC6.4", "CC6.5", "CC9.1"]) assert.ok(!catalog.controls.some((c) => c.reference.includes(id)), id);
});

test("no compliance verdict words in catalog text", () => {
  const text = JSON.stringify(catalog);
  assert.doesNotMatch(text, /\b(compliant|certified|certification)\b/i);
});

test("controls.mjs prints soc2 agent controls only, and all with --all", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "soc2"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const ids = JSON.parse(r.stdout).controls.map((c) => c.id);
  assert.ok(ids.includes("SOC2-CC6.1"));
  assert.ok(!ids.includes("SOC2-CC9.2"));
  const all = spawnSync(process.execPath, [script, "--framework", "soc2", "--all"], { encoding: "utf8" });
  assert.equal(all.status, 0, all.stderr);
  assert.equal(JSON.parse(all.stdout).controls.length, catalog.controls.length);
});
