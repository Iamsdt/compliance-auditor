// The host agent's judgments file and its validator.
// The file is written by an AI agent that may have read prompt-injected text in the audited
// repo, so every field is checked strictly: unknown keys, enums, size limits, and every cited
// file:line must exist inside the repository (symlinks followed by resolveInRoot).
// validateJudgments(jf, catalog, root, evidence) returns string[] of errors, each naming the
// JSON path of the bad entry. The JSON Schema in references/judgments.schema.json mirrors it.
import fs from "node:fs";
import path from "node:path";
import { STATUS, CONFIDENCE, isObj, oneOf, validateLocation } from "./schema.mjs";
import { resolveInRoot } from "./paths.mjs";
import { isExcluded, MAX_FILE_BYTES, FOLD_CASE } from "./files.mjs";
import { REPORT_FILE_NAMES } from "../report.mjs";

export const MAX_JUDGMENTS_BYTES = 2 * 1024 * 1024;
export const MAX_RATIONALE = 4000;
export const MAX_TITLE = 200;
export const MAX_ASSESSOR = 200;
export const MAX_ORG_ITEM = 500;
export const MAX_ORG_ITEMS = 20;
export const MAX_LOCATIONS = 50;
export const MAX_EVIDENCE_IDS = 200;
// Cited files larger than the scanners' own limit are refused (scanners skip them too).
export const MAX_CITED_FILE_BYTES = MAX_FILE_BYTES;

export const JUDGMENTS_FILE_REQUIRED = Object.freeze(["framework", "assessor", "judgments"]);
export const JUDGMENT_REQUIRED = Object.freeze([
  "controlId", "status", "locations", "evidenceIds", "rationale", "confidence", "missingOrgEvidence",
]);
export const JUDGMENT_OPTIONAL = Object.freeze(["title"]);
export const JUDGMENT_KEYS = Object.freeze([...JUDGMENT_REQUIRED, ...JUDGMENT_OPTIONAL]);

// Controls an agent may judge. "scanner" controls are decided by rules alone.
export const JUDGEABLE_ASSESSMENTS = Object.freeze(["agent", "organizational"]);

const show = (v) => JSON.stringify(typeof v === "string" && v.length > 80 ? v.slice(0, 80) + "…" : v);

const text = (max, { empty = false } = {}) => (v, p, e) => {
  if (typeof v !== "string") return e.push(`${p} must be a string`);
  if (!empty && v.trim() === "") return e.push(`${p} must not be empty`);
  if (v.length > max) e.push(`${p} is ${v.length} characters; the limit is ${max}`);
};

const list = (max, each) => (v, p, e) => {
  if (!Array.isArray(v)) return e.push(`${p} must be an array`);
  if (v.length > max) return e.push(`${p} has ${v.length} entries; the limit is ${max}`);
  v.forEach((x, i) => each(x, `${p}[${i}]`, e));
};

function keysOf(v, p, e, allowed, required) {
  for (const k of Object.keys(v)) {
    if (!allowed.includes(k)) e.push(`${p}.${k} is an unknown key; valid keys: ${allowed.join(", ")}`);
  }
  for (const k of required) if (!Object.hasOwn(v, k)) e.push(`${p}.${k} is required`);
}

// Counts lines like report.mjs does (a trailing newline does not start a new line).
function lineCount(file) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  if (lines.length && lines.at(-1) === "") lines.pop();
  return lines.length;
}

// Shape error with the failing field's value appended, e.g. "$.judgments[0].locations[1].path ... (got "../x")".
function withValue(msg, loc, p) {
  const field = /^\$\.(\w+)/.exec(msg)?.[1];
  const rest = p + msg.slice(1);
  if (field && isObj(loc) && Object.hasOwn(loc, field)) return `${rest} (got ${show(loc[field])})`;
  return rest;
}

// Checks one cited location against the repository. `files` caches path -> lines | error.
function checkCitedLocation(loc, p, e, ctx, files) {
  const shapeErrors = validateLocation(loc);
  if (shapeErrors.length) return e.push(...shapeErrors.map((m) => withValue(m, loc, p)));
  if (!files.has(loc.path)) files.set(loc.path, inspectFile(ctx, loc.path));
  const info = files.get(loc.path);
  if (typeof info === "string") return e.push(`${p}.path ${show(loc.path)} ${info}`);
  if (loc.endLine > info) {
    e.push(`${p} ${loc.path}:${loc.startLine}-${loc.endLine} is past the end of the file (${info} lines)`);
  }
}

// Why a real path is one of the tool's own files, or null. Works for every layout:
// --out outside the repo, --out inside it, --out equal to it, and the --repo clone at
// OUT/.work/repo (whose files are the audited source, not outputs).
// ctx.foldCase (macOS default): compare paths case-insensitively, since "OUT/.WORK" names
// the same directory as "out/.work" on a case-insensitive file system.
function toolOutput(ctx, realPath) {
  const f = ctx.foldCase ? (s) => s.toLowerCase() : (s) => s;
  const real = f(realPath);
  const inside = (p, dir) => p === dir || p.startsWith(dir + path.sep);
  if (ctx.realJudgments && real === f(ctx.realJudgments)) return "is the judgments file itself";
  if (!ctx.realOut) return null;
  const out = f(ctx.realOut);
  const root = f(ctx.realRoot);
  const work = path.join(out, ".work");
  const cloneFile = root.startsWith(work + path.sep) && inside(real, root);
  if (inside(real, work) && !cloneFile) return "is inside the --out directory's .work folder (the tool's own output)";
  if (path.dirname(real) === out && REPORT_FILE_NAMES.map(f).includes(path.basename(real))) {
    return "is a report in the --out directory (the tool's own output)";
  }
  return null;
}

// Line count of a repo file, or a string saying why it cannot be cited.
// ctx: {root, realRoot, realOut, realJudgments, foldCase} (realOut and realJudgments may be null).
function inspectFile(ctx, rel) {
  if (isExcluded(rel, { foldCase: ctx.foldCase })) return "is in an excluded vendored/generated directory (or is a minified bundle)";
  let real;
  try {
    real = resolveInRoot(ctx.root, rel);
  } catch (err) {
    return /outside the repository/.test(err?.message) ? "is outside the repository root" : "cannot be resolved";
  }
  // Checked again on the real path, so a symlink into node_modules/ does not get through.
  if (isExcluded(path.relative(ctx.realRoot, real).split(path.sep).join("/"), { foldCase: ctx.foldCase })) {
    return "resolves into an excluded vendored/generated directory (or a minified bundle)";
  }
  const own = toolOutput(ctx, real);
  if (own) return own;
  let st;
  try { st = fs.statSync(real); } catch { return "does not exist in the repository"; }
  if (!st.isFile()) return "is not a regular file";
  if (st.size > MAX_CITED_FILE_BYTES) return `is larger than ${MAX_CITED_FILE_BYTES} bytes (1 MB, the scanners' limit) and cannot be cited`;
  try { return lineCount(real); } catch { return "cannot be read"; }
}

// realpathSync.native: on macOS it returns the on-disk case, which the JS version does not.
const realOrNull = (p) => {
  if (!p) return null;
  try { return fs.realpathSync.native(p); } catch { return path.resolve(p); }
};

// opts.outDir and opts.judgmentsFile: citations inside the output directory or of the
// judgments file are refused, so a pass cannot rest on the tool's own files.
export function validateJudgments(jf, catalog, root, evidence = [], { outDir = null, judgmentsFile = null, foldCase = FOLD_CASE } = {}) {
  const e = [];
  if (!isObj(jf)) return ["$ must be an object with keys " + JUDGMENTS_FILE_REQUIRED.join(", ")];
  keysOf(jf, "$", e, JUDGMENTS_FILE_REQUIRED, JUDGMENTS_FILE_REQUIRED);
  if (Object.hasOwn(jf, "framework") && jf.framework !== catalog.framework) {
    e.push(`$.framework is ${show(jf.framework)} but --framework is "${catalog.framework}"`);
  }
  if (Object.hasOwn(jf, "assessor")) text(MAX_ASSESSOR)(jf.assessor, "$.assessor", e);
  if (!Object.hasOwn(jf, "judgments")) return e;
  if (!Array.isArray(jf.judgments)) return [...e, "$.judgments must be an array"];

  const controls = new Map(catalog.controls.map((c) => [c.id, c]));
  const judgeable = catalog.controls.filter((c) => JUDGEABLE_ASSESSMENTS.includes(c.assessment)).map((c) => c.id);
  const evidenceIds = new Set(evidence.map((x) => x.id));
  const files = new Map();
  const ctx = { root, realRoot: realOrNull(root), realOut: realOrNull(outDir), realJudgments: realOrNull(judgmentsFile), foldCase };
  const seen = new Set();

  if (jf.judgments.length > catalog.controls.length) {
    e.push(`$.judgments has ${jf.judgments.length} entries but the catalog has only ${catalog.controls.length} controls`);
  }
  jf.judgments.slice(0, catalog.controls.length).forEach((j, i) => {
    const p = `$.judgments[${i}]`;
    if (!isObj(j)) return e.push(`${p} must be an object`);
    keysOf(j, p, e, JUDGMENT_KEYS, JUDGMENT_REQUIRED);

    if (Object.hasOwn(j, "controlId")) {
      const id = j.controlId;
      const c = typeof id === "string" ? controls.get(id) : undefined;
      if (!c) e.push(`${p}.controlId ${show(id)} is not a ${catalog.framework} control; valid ids: ${judgeable.join(", ")}`);
      else if (!JUDGEABLE_ASSESSMENTS.includes(c.assessment)) {
        e.push(`${p}.controlId "${id}" is decided by scanner rules only; valid ids: ${judgeable.join(", ")}`);
      } else if (seen.has(id)) e.push(`${p}.controlId "${id}" is duplicated; give one judgment per control`);
      else seen.add(id);
    }
    if (Object.hasOwn(j, "status")) oneOf(STATUS)(j.status, `${p}.status`, e);
    if (Object.hasOwn(j, "confidence")) oneOf(CONFIDENCE)(j.confidence, `${p}.confidence`, e);
    if (Object.hasOwn(j, "rationale")) text(MAX_RATIONALE)(j.rationale, `${p}.rationale`, e);
    if (Object.hasOwn(j, "title")) text(MAX_TITLE)(j.title, `${p}.title`, e);
    if (Object.hasOwn(j, "missingOrgEvidence")) list(MAX_ORG_ITEMS, text(MAX_ORG_ITEM))(j.missingOrgEvidence, `${p}.missingOrgEvidence`, e);
    if (Object.hasOwn(j, "locations")) {
      list(MAX_LOCATIONS, (loc, lp, le) => checkCitedLocation(loc, lp, le, ctx, files))(j.locations, `${p}.locations`, e);
    }
    if (Object.hasOwn(j, "evidenceIds")) {
      list(MAX_EVIDENCE_IDS, (id, ip, ie) => {
        if (typeof id !== "string") return ie.push(`${ip} must be a string`);
        if (!evidenceIds.has(id)) ie.push(`${ip} ${show(id)} is not an evidence id in evidence.json (${evidenceIds.size} items)`);
      })(j.evidenceIds, `${p}.evidenceIds`, e);
    }
  });
  return e;
}
