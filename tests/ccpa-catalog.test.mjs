import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadCatalog, listFrameworks, validateCatalog } from "../skills/compliance-auditor/scripts/lib/catalog.mjs";
import { SCANNER_CATEGORIES } from "../skills/compliance-auditor/scripts/lib/rules.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const skill = path.join(here, "..", "skills", "compliance-auditor");
const script = path.join(skill, "scripts", "controls.mjs");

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

const catalog = loadCatalog("ccpa");
const byId = (id) => catalog.controls.find((c) => c.id === id);

test("ccpa catalog loads and validates", () => {
  assert.ok(listFrameworks().includes("ccpa"));
  assert.equal(catalog.framework, "ccpa");
  assert.equal(catalog.version, "ccpa-2026.12.1");
  assert.deepEqual(validateCatalog(catalog), []);
  assert.ok(catalog.controls.length >= 8 && catalog.controls.length <= 14);
  assert.equal(new Set(catalog.controls.map((c) => c.id)).size, catalog.controls.length);
});

test("ccpa control ids, references and urls agree", () => {
  for (const c of catalog.controls) {
    const m = c.id.match(/^CCPA-(1798\.\d+)([a-z]\d*)?$/);
    assert.ok(m, `${c.id}: id must be CCPA-1798.<section>[subdivision]`);
    const [, section, sub] = m;
    // The id's section is the first statute section cited.
    assert.match(c.reference, new RegExp(`^Civ\\. Code §${section.replace(".", "\\.")}\\b`), c.id);
    if (sub) {
      const letter = sub[0];
      const para = sub.slice(1);
      const cite = para ? `(${letter})(${para})` : `(${letter})`;
      assert.ok(c.reference.includes(cite), `${c.id}: reference must cite ${cite}`);
    }
    const url = new URL(c.referenceUrl);
    assert.equal(url.protocol, "https:", c.id);
    assert.ok(["leginfo.legislature.ca.gov", "cppa.ca.gov"].includes(url.hostname), `${c.id}: ${url.hostname}`);
    if (url.hostname === "leginfo.legislature.ca.gov") {
      assert.equal(url.searchParams.get("lawCode"), "CIV", c.id);
      const num = url.searchParams.get("sectionNum");
      assert.ok(c.reference.includes(`§${num}`), `${c.id}: url section ${num} not cited`);
    }
    assert.ok(c.title && c.summary && c.remediation, c.id);
  }
});

test("ccpa rule-backed controls use checks and categories that exist", () => {
  const checks = ruleChecks();
  const categories = new Set(Object.values(SCANNER_CATEGORIES).flat());
  for (const c of catalog.controls) {
    for (const r of c.rules) {
      if (r.when.check) assert.ok(checks.has(r.when.check), `${c.id}: unknown check ${r.when.check}`);
      if (r.when.category) assert.ok(categories.has(r.when.category), `${c.id}: no scanner emits ${r.when.category}`);
      // The evidence the rule matches must be in a category the control lists.
      const cat = r.when.category ?? checks.get(r.when.check);
      assert.ok(c.evidenceCategories.includes(cat), `${c.id}: ${r.when.check ?? cat} emits ${cat}, not listed`);
    }
  }
  // partial: §1798.105(c) and 11 CCR §7022 require deletion on request, not a self-service endpoint.
  assert.deepEqual(byId("CCPA-1798.105").rules,
    [{ when: { check: "no-erasure-endpoint" }, status: "partial", severity: "high", overridable: true }]);
  const sec = byId("CCPA-1798.100e").rules.map((r) => r.when.check ?? r.when.category).sort();
  assert.deepEqual(sec, ["credentials", "dependencies", "pii-log", "sql-concat", "weak-hash"]);
  assert.ok(byId("CCPA-1798.100e").rules.every((r) => !r.overridable));
  // §1798.100(e) asks for reasonable security; it does not forbid personal data in logs (unlike GDPR-32).
  assert.deepEqual(byId("CCPA-1798.100e").rules.find((r) => r.when.check === "pii-log"),
    { when: { check: "pii-log" }, status: "partial", severity: "medium" });
  // Trackers without GPC handling is a heuristic: partial, never fail, and overridable.
  assert.deepEqual(byId("CCPA-1798.135").rules,
    [{ when: { check: "tracker-without-gpc" }, status: "partial", severity: "medium", overridable: true }]);
});

test("ccpa rulings: no not_applicable from code alone; a login alone is not a 1798.121 gap", () => {
  for (const id of ["CCPA-1798.120", "CCPA-1798.135"]) {
    const s = byId(id).summary;
    assert.match(s, /judge this control unknown and ask the organization to confirm/, id);
    assert.match(s, /do not mark it not_applicable from code alone/, id);
  }
  const spi = byId("CCPA-1798.121");
  assert.match(spi.summary, /login and password alone are not a gap under this control unless/);
  assert.ok(spi.agentQuestions.some((q) => /login credentials only to sign the user in is a permitted purpose/.test(q)));
  assert.match(catalog.scopeNote, /§1798\.140\(d\)/);
  assert.match(catalog.scopeNote, /§1798\.145/);
});

test("ccpa legal-review fixes", () => {
  const sec = byId("CCPA-1798.100e");
  assert.match(sec.summary, /masking personal data in logs/);
  assert.doesNotMatch(sec.summary, /keeping personal data out of logs/);
  assert.equal(new URL(sec.referenceUrl).searchParams.get("sectionNum"), "1798.100");
  const del = byId("CCPA-1798.105");
  assert.equal(del.reference, "Civ. Code §1798.105(a), (c), (d); 11 CCR §7022");
  assert.match(del.summary, /documented manual or admin erasure process .* can satisfy the right/);
  assert.match(del.summary, /needs organizational evidence/);
  assert.ok(del.agentQuestions.some((q) => /documented manual process.*missingOrgEvidence/.test(q)));
  const oo = byId("CCPA-1798.120");
  assert.match(oo.reference, /§7004$/);
  assert.ok(oo.agentQuestions.some((q) => /equal prominence.*11 CCR §7004/.test(q)));
  const spi = byId("CCPA-1798.121");
  assert.match(spi.reference, /§1798\.121\(a\)-\(b\), \(d\)/);
  assert.match(spi.summary, /citizenship or immigration status, religious or philosophical beliefs/);
  assert.match(spi.summary, /without the purpose of inferring characteristics .* not subject to this right/);
  assert.match(spi.agentQuestions[0], /citizenship or immigration status/);
  const admt = byId("CCPA-1798.185a15");
  assert.match(admt.agentQuestions[0], /§7001\(ddd\)/);
  assert.match(admt.agentQuestions[0], /Insurance pricing, advertising and fraud scoring alone are not significant decisions/);
  assert.ok(!admt.agentQuestions.some((q) => /insurance or healthcare eligibility/.test(q)));
  const aud = byId("CCPA-1798.185a14");
  assert.doesNotMatch(aud.summary, /certain larger businesses/);
  assert.match(aud.summary, /half or more of their revenue from selling or sharing/);
  assert.match(aud.summary, /began before 2026 needs a documented risk assessment by 31 December 2027/);
});

test("ccpa organizational controls require org evidence; agent controls have questions", () => {
  const org = catalog.controls.filter((c) => c.assessment === "organizational");
  assert.deepEqual(org.map((c) => c.id).sort(), ["CCPA-1798.100d", "CCPA-1798.185a14"]);
  for (const c of org) {
    assert.equal(c.orgEvidenceRequired, true, c.id);
    assert.deepEqual(c.agentQuestions, [], c.id);
    assert.deepEqual(c.rules, [], c.id);
  }
  for (const c of catalog.controls.filter((x) => x.assessment === "agent")) {
    assert.ok(c.agentQuestions.length >= 2 && c.agentQuestions.length <= 5, c.id);
  }
});

test("controls.mjs prints ccpa agent controls and hides organizational ones without --all", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "ccpa"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const ids = JSON.parse(r.stdout).controls.map((c) => c.id);
  assert.ok(ids.includes("CCPA-1798.105") && ids.includes("CCPA-1798.135"));
  assert.ok(!ids.includes("CCPA-1798.100d"));
  const all = spawnSync(process.execPath, [script, "--framework", "ccpa", "--all"], { encoding: "utf8" });
  assert.equal(all.status, 0, all.stderr);
  assert.equal(JSON.parse(all.stdout).controls.length, catalog.controls.length);
});
