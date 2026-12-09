// Control catalogs: JSON files in assets/catalogs/<framework>.json.
// validateCatalog(obj) returns string[] of errors, each starting with a JSON path.
import fs from "node:fs";
import path from "node:path";
import { SKILL_DIR } from "./paths.mjs";
import { STATUS, SEVERITY, EVIDENCE_CATEGORY, isObj, bool, oneOf, arrayOf, shape } from "./schema.mjs";

export const CATALOG_DIR = path.join(SKILL_DIR, "assets", "catalogs");
export const ASSESSMENT = Object.freeze(["scanner", "agent", "organizational"]);

const str = (v, p, e) => { if (typeof v !== "string" || v === "") e.push(`${p} must be a non-empty string`); };
const httpsUrl = (v, p, e) => { if (typeof v !== "string" || !v.startsWith("https://")) e.push(`${p} must be an https:// URL`); };

// `when` has optional keys check / category, at least one required.
const checkWhen = (v, p, e) => {
  if (!isObj(v)) return e.push(`${p} must be an object`);
  for (const k of Object.keys(v)) if (k !== "check" && k !== "category") e.push(`${p}.${k} is an unknown key`);
  if (!("check" in v) && !("category" in v)) e.push(`${p} needs "check" or "category"`);
  if ("check" in v) str(v.check, `${p}.check`, e);
  if ("category" in v) oneOf(EVIDENCE_CATEGORY)(v.category, `${p}.category`, e);
};

const baseRuleShape = shape({ when: checkWhen, status: oneOf(STATUS), severity: oneOf(SEVERITY) });
// `overridable` is optional (default false): an agent judgment citing file:line may replace this rule's result.
const ruleShape = (v, p, e) => {
  if (!isObj(v)) return e.push(`${p} must be an object`);
  const { overridable, ...rest } = v;
  baseRuleShape(rest, p, e);
  if ("overridable" in v) bool(overridable, `${p}.overridable`, e);
  if (v.status === "pass") e.push(`${p}.status must not be "pass" (a scanner match cannot prove compliance)`);
};
const controlShape = shape({
  id: str, title: str, reference: str, referenceUrl: httpsUrl, summary: str,
  evidenceCategories: arrayOf(oneOf(EVIDENCE_CATEGORY)),
  assessment: oneOf(ASSESSMENT), orgEvidenceRequired: bool,
  agentQuestions: arrayOf(str), rules: arrayOf(ruleShape),
  remediation: str, defaultSeverity: oneOf(SEVERITY),
});
const baseCatalogShape = shape({ framework: str, title: str, version: str, controls: arrayOf(controlShape) });
// Longest scope note accepted: a short paragraph, shown in the report's executive summary.
export const MAX_SCOPE_NOTE = 600;
// `scopeNote` is optional: what a code audit against this framework cannot settle (who the law
// covers, commencement dates, what the attestation is). Plain text; the report renders it as text.
const scopeNote = (v, p, e) => {
  str(v, p, e);
  if (typeof v === "string" && v.length > MAX_SCOPE_NOTE) e.push(`${p} must be at most ${MAX_SCOPE_NOTE} characters`);
};
const catalogShape = (v, p, e) => {
  if (!isObj(v)) return e.push(`${p} must be an object`);
  const { scopeNote: note, ...rest } = v;
  baseCatalogShape(rest, p, e);
  if ("scopeNote" in v) scopeNote(note, `${p}.scopeNote`, e);
};

export function validateCatalog(obj) {
  const errors = [];
  catalogShape(obj, "$", errors);
  if (isObj(obj) && Array.isArray(obj.controls)) {
    if (obj.controls.length === 0) errors.push("$.controls must not be empty");
    const seen = new Set();
    obj.controls.forEach((c, i) => {
      if (!isObj(c)) return;
      if (seen.has(c.id)) errors.push(`$.controls[${i}].id "${c.id}" is duplicated`);
      seen.add(c.id);
      if (c.assessment === "agent" && Array.isArray(c.agentQuestions) && c.agentQuestions.length === 0) {
        errors.push(`$.controls[${i}].agentQuestions must not be empty for agent controls`);
      }
    });
  }
  return errors;
}

export function listFrameworks() {
  return fs.readdirSync(CATALOG_DIR).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort();
}

export class UsageError extends Error {}

export function loadCatalog(framework) {
  const valid = listFrameworks();
  if (typeof framework !== "string" || !valid.includes(framework)) {
    throw new UsageError(`Unknown framework "${framework}". Valid frameworks: ${valid.join(", ")}`);
  }
  const catalog = JSON.parse(fs.readFileSync(path.join(CATALOG_DIR, `${framework}.json`), "utf8"));
  if (catalog.framework !== framework) {
    throw new Error(`Catalog ${framework}.json declares framework "${catalog.framework}"; it must match the file name`);
  }
  return catalog;
}
