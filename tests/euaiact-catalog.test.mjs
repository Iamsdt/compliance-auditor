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
const EURLEX = "https://eur-lex.europa.eu/eli/reg/2024/1689/oj";

// check -> category, from the top-level metadata block of each ast-grep rule YAML.
function ruleChecks() {
  // Derived by the ast-grep scanner, no YAML.
  const found = new Map([
    ["no-erasure-endpoint", "data_subject_rights"], ["tracker-without-gpc", "consent"],
    ["ai-without-disclosure", "ai_systems"],
  ]);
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

const catalog = loadCatalog("euaiact");
const byId = (id) => catalog.controls.find((c) => c.id === id);
const rule = (id, key) => byId(id).rules.find((r) => (r.when.check ?? r.when.category) === key);
// Articles and Annexes of Regulation (EU) 2024/1689 (113 articles, 13 annexes).
const REF = /^(Art\. ([1-9]\d?|10\d|11[0-3])|Annex (I|II|III|IV|V|VI|VII|VIII|IX|X|XI|XII|XIII))$/;
// Controls whose obligations apply only to high-risk AI systems (Chapter III, Sections 2 and 3).
const HIGH_RISK = ["EUAIA-Art9", "EUAIA-Art10", "EUAIA-Art11", "EUAIA-Art12", "EUAIA-Art14", "EUAIA-Art15", "EUAIA-Art26"];

test("euaiact catalog loads and validates", () => {
  assert.ok(listFrameworks().includes("euaiact"));
  assert.equal(catalog.framework, "euaiact");
  assert.equal(catalog.version, "euaiact-2026.12.1");
  assert.deepEqual(validateCatalog(catalog), []);
  assert.ok(catalog.controls.length >= 10 && catalog.controls.length <= 13, `${catalog.controls.length} controls`);
  assert.equal(new Set(catalog.controls.map((c) => c.id)).size, catalog.controls.length);
});

test("control ids name the first article of their reference", () => {
  for (const c of catalog.controls) {
    assert.match(c.id, /^EUAIA-Art\d+$/, c.id);
    assert.equal(c.referenceUrl, EURLEX, c.id);
    const refs = c.reference.split(/,\s*/);
    for (const r of refs) assert.match(r, REF, `${c.id}: "${r}" is not an article or annex of 2024/1689`);
    assert.equal(c.id, `EUAIA-Art${refs[0].slice("Art. ".length)}`, `${c.id} vs ${c.reference}`);
    assert.ok(c.title && c.summary && c.remediation, c.id);
    assert.ok(c.evidenceCategories.includes("ai_systems"), `${c.id} lists the AI inventory`);
  }
  // No article is claimed by two catalog controls.
  const all = catalog.controls.flatMap((c) => c.reference.split(/,\s*/));
  assert.equal(new Set(all).size, all.length);
});

test("rule-backed controls use checks and categories that exist and list their category", () => {
  const checks = ruleChecks();
  const categories = new Set(Object.values(SCANNER_CATEGORIES).flat());
  assert.ok(categories.has("ai_systems"), "a scanner emits ai_systems");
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

test("statuses follow the project rules: no fail where applicability is an org fact", () => {
  // Art. 50 transparency: the disclosure inference is partial and overridable by a cited notice.
  assert.deepEqual(byId("EUAIA-Art50").rules,
    [{ when: { check: "ai-without-disclosure" }, status: "partial", severity: "medium", overridable: true }]);
  assert.ok(byId("EUAIA-Art50").agentQuestions.some((q) => /ai-without-disclosure matches .*Cite the disclosure/.test(q)));
  // Art. 15 applies only to high-risk systems, which code cannot show: the security gaps the
  // code proves are partial here (fail in soc2 and iso27701, where applicability is not in doubt).
  assert.deepEqual(rule("EUAIA-Art15", "credentials"), { when: { category: "credentials" }, status: "partial", severity: "critical" });
  assert.deepEqual(rule("EUAIA-Art15", "sql-concat"), { when: { check: "sql-concat" }, status: "partial", severity: "high" });
  assert.deepEqual(rule("EUAIA-Art15", "tls-verify-disabled"),
    { when: { check: "tls-verify-disabled" }, status: "partial", severity: "high", overridable: true });
  assert.ok(byId("EUAIA-Art15").agentQuestions.some((q) => /tls-verify-disabled matches .*only in tests.*never runs against production/.test(q)));
  assert.ok(catalog.controls.every((c) => c.rules.every((r) => r.status === "partial")));
  // Each scanner check decides one control only.
  const keys = catalog.controls.flatMap((c) => c.rules.map((r) => r.when.check ?? r.when.category));
  assert.equal(new Set(keys).size, keys.length);
  // Privacy-law inferences belong to the privacy catalogs.
  for (const k of ["no-erasure-endpoint", "tracker-without-gpc", "pii-log"]) assert.ok(!keys.includes(k), k);
  // ai-sdk is inventory evidence: it never decides a control on its own.
  assert.ok(!keys.includes("ai-sdk") && !keys.includes("ai-disclosure") && !keys.includes("ai_systems"));
});

test("classification comes first and asks for the use case and the role", () => {
  const c = catalog.controls[0];
  assert.equal(c.id, "EUAIA-Art6");
  assert.equal(c.assessment, "agent");
  assert.equal(c.orgEvidenceRequired, true);
  const qs = c.agentQuestions.join("\n");
  assert.match(qs, /ai-sdk evidence/);
  assert.match(qs, /Annex III area/);
  assert.match(qs, /Annex I/);
  assert.match(qs, /\(provider\).*\(deployer\)/);
  assert.match(qs, /Article 6\(3\)/);
});

test("high-risk controls say they apply only to high-risk systems and point to the classification", () => {
  for (const id of HIGH_RISK) {
    const c = byId(id);
    assert.match(c.title, /\(high-risk systems only\)$/, id);
    assert.match(c.summary, /^Applies only (if the system is high-risk|to deployers of high-risk systems)/, id);
    assert.equal(c.orgEvidenceRequired, true, id);
    assert.match(c.remediation, /EUAIA-Art6/, id);
  }
  assert.match(byId("EUAIA-Art9").summary, /2 December 2027 for Annex III systems and 2 August 2028 for Annex I systems/);
  assert.match(byId("EUAIA-Art15").summary, /agent judges fail only for a system confirmed as high-risk/);
});

test("prohibited practices and GPAI duties carry the dates in force", () => {
  const art5 = byId("EUAIA-Art5");
  assert.equal(art5.defaultSeverity, "critical");
  assert.match(art5.summary, /since 2 February 2025/);
  assert.match(art5.summary, /Regulation \(EU\) 2026\/1744 adds .* from 2 December 2026/);
  const qs = art5.agentQuestions.join("\n");
  for (const re of [/emotions/, /social behaviour/, /biometric data/, /manipulative/, /intimate images/]) assert.match(qs, re);
  assert.match(byId("EUAIA-Art4").summary, /2 February 2025.*2026\/1744 changed its wording/);
  assert.match(byId("EUAIA-Art50").summary, /since 2 August 2026/);
  const art53 = byId("EUAIA-Art53");
  assert.match(art53.summary, /^Applies only to providers of general-purpose AI models/);
  assert.match(art53.summary, /Calling a third-party model through an API does not make the organization a GPAI model provider/);
  assert.match(art53.summary, /2 August 2025.*2 August 2027/);
});

test("organizational controls require org evidence and ask no code questions", () => {
  const org = catalog.controls.filter((c) => c.assessment === "organizational");
  assert.deepEqual(org.map((c) => c.id).sort(), ["EUAIA-Art11", "EUAIA-Art26", "EUAIA-Art4", "EUAIA-Art9"]);
  for (const c of org) {
    assert.equal(c.orgEvidenceRequired, true, c.id);
    assert.deepEqual(c.agentQuestions, [], c.id);
    assert.deepEqual(c.rules, [], c.id);
  }
  for (const c of catalog.controls.filter((x) => x.assessment === "agent")) {
    assert.ok(c.agentQuestions.length >= 2 && c.agentQuestions.length <= 5, c.id);
  }
  // Art. 50 is the only agent control with no org-evidence cap: a cited notice can pass it.
  assert.deepEqual(catalog.controls.filter((c) => !c.orgEvidenceRequired).map((c) => c.id), ["EUAIA-Art50"]);
});

test("scope note says classification decides applicability and this is not legal advice", () => {
  const n = catalog.scopeNote;
  assert.ok(n.length <= MAX_SCOPE_NOTE - 150, `${n.length} chars`);
  assert.doesNotMatch(n, /[<>]/);
  assert.match(n, /Regulation \(EU\) 2024\/1689, as amended by Regulation \(EU\) 2026\/1744/);
  assert.match(n, /applies by risk class and role, which code cannot show/);
  assert.match(n, /provider or deployer/);
  assert.match(n, /2 December 2027 \(Annex III\) or 2 August 2028 \(Annex I\)/);
  assert.match(n, /not legal advice or a conformity assessment/);
  assert.match(n, /pass means only that the repository shows no gap/);
});

test("no compliance verdict words in catalog text", () => {
  assert.doesNotMatch(JSON.stringify(catalog), /\b(compliant|certified)\b/i);
});

test("controls.mjs prints euaiact agent controls only, and all with --all", () => {
  const r = spawnSync(process.execPath, [script, "--framework", "euaiact"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  const ids = out.controls.map((c) => c.id);
  assert.ok(ids.includes("EUAIA-Art6") && ids.includes("EUAIA-Art50") && ids.includes("EUAIA-Art15"));
  assert.ok(!ids.includes("EUAIA-Art4") && !ids.includes("EUAIA-Art9"));
  assert.equal(out.scopeNote, catalog.scopeNote);
  const all = spawnSync(process.execPath, [script, "--framework", "euaiact", "--all"], { encoding: "utf8" });
  assert.equal(all.status, 0, all.stderr);
  assert.equal(JSON.parse(all.stdout).controls.length, catalog.controls.length);
});
