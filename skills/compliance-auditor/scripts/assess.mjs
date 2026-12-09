// Turns scanner evidence and the host agent's judgments into findings for one framework.
// Usage: node assess.mjs --framework <name> --out DIR [--root PATH] [--judgments FILE]
// --root defaults to the root recorded in profile.json; if given it must be the same directory.
// Reads DIR/.work/{profile,evidence,runs}.json, writes DIR/.work/findings.<framework>.json.
// Invalid judgments: every error is printed and the exit code is 2; fix the file and rerun.
//
// Precedence per control:
//  1. Scanner rules. A non-overridable scanner `fail` stays; the agent cannot turn it into `pass`.
//     An `overridable` rule result is replaced by a judgment with status pass, partial or fail
//     that cites >= 1 file:line location.
//  2. The agent's judgment (agent and organizational controls).
//  3. Caps: `pass` or `not_applicable` without a cited file:line -> `unknown`; orgEvidenceRequired -> `pass` capped
//     at `partial`; a scanner the control relies on did not run and the judgment cites no
//     file:line -> `unknown`; no finding at all -> `unknown`, "needs review".
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { validateEvidence, validateFinding, validateProfile, validateScannerRun } from "./lib/schema.mjs";
import { loadCatalog, validateCatalog, UsageError } from "./lib/catalog.mjs";
import { validateJudgments, MAX_JUDGMENTS_BYTES } from "./lib/judgments.mjs";
import { OutDirError, prepareOutDir, writeFileSafe } from "./lib/outdir.mjs";
import { isMain } from "./lib/main.mjs";
import { matchRules, ruleTitle, highestConfidence, describeMatches, scannerGaps, gapReason } from "./lib/rules.mjs";

const USAGE = "usage: node assess.mjs --framework <name> --out DIR [--root PATH] [--judgments FILE]";
// Judgment statuses that may replace an overridable scanner result (with cited file:line).
const OVERRIDING_STATUS = Object.freeze(["pass", "partial", "fail"]);

const STATUS_WORDS = {
  pass: "implemented", fail: "not implemented", partial: "partially implemented",
  unknown: "not determined", not_applicable: "not applicable",
};

const severityFor = (status, control) => (status === "pass" || status === "not_applicable" ? "info" : control.defaultSeverity);
const needsReview = (control) => `Needs review. ${control.remediation}`;
const orgDefault = (control) => [`Organizational records for ${control.id} (${control.title})`];

function dedupeLocations(locs) {
  const seen = new Set();
  return locs.filter((l) => {
    const k = `${l.path}:${l.startLine}:${l.endLine}`;
    return seen.has(k) ? false : (seen.add(k), true);
  });
}

function scannerFinding(framework, control, { rule, key, items, context = [], contextMore = 0 }) {
  const cited = [...items, ...context];
  const asLocation = (ev, role) => ({ ...ev.location, ...(role ? { role } : {}) });
  return {
    id: `F-${control.id}-rule-${key}`,
    framework, controlId: control.id, title: ruleTitle(rule, control),
    severity: rule.severity, status: rule.status,
    evidence: dedupeLocations([
      ...items.filter((ev) => ev.location).map((ev) => asLocation(ev)),
      ...context.filter((ev) => ev.location).map((ev) => asLocation(ev, "context")),
    ]),
    evidenceIds: cited.map((ev) => ev.id),
    explanation: describeMatches(rule, items, context, contextMore),
    recommendation: control.remediation,
    confidence: highestConfidence(items),
    provenance: "scanner",
    missingOrgEvidence: control.orgEvidenceRequired ? orgDefault(control) : [],
  };
}

function agentFinding(framework, control, j, { evById, gaps, replaced, standingFails }) {
  const cited = j.evidenceIds.map((id) => evById.get(id)).filter(Boolean);
  const located = j.locations.length > 0 || cited.some((ev) => ev.location);
  const notes = [];
  let status = j.status;
  let capped = false;

  if ((status === "pass" || status === "not_applicable") && !located) {
    notes.push(`Capped to unknown: a ${status} needs evidence, and the judgment has no cited file or line range.`);
    status = "unknown"; capped = true;
  }
  if (gaps.length && !located && status !== "unknown") {
    status = "unknown"; capped = true;
    notes.push(`Capped to unknown: ${gaps.map(gapReason).join("; ")}, and the judgment cites no file:line evidence.`);
  }
  if (status === "pass" && control.orgEvidenceRequired) {
    status = "partial";
    notes.push("Capped at partial: this control also depends on records the organization holds.");
  }
  if (replaced.length) {
    notes.push(`This judgment, backed by cited source, replaces the scanner inference ${replaced.join(", ")}.`);
  }
  if (standingFails.length && (status === "pass" || status === "not_applicable")) {
    notes.push(`The control stays failed because of scanner finding(s): ${standingFails.join(", ")}.`);
  }

  let missing = [...j.missingOrgEvidence];
  if (control.orgEvidenceRequired && missing.length === 0) missing = orgDefault(control);
  return {
    id: `F-${control.id}-agent`,
    framework, controlId: control.id,
    title: j.title ?? `${control.title}: ${STATUS_WORDS[status]}`,
    severity: severityFor(status, control), status,
    evidence: dedupeLocations(j.locations.map((l) => ({ path: l.path, startLine: l.startLine, endLine: l.endLine }))),
    evidenceIds: [...new Set(j.evidenceIds)],
    explanation: [j.rationale, ...notes].join("\n\n"),
    recommendation: status === "unknown" ? needsReview(control) : control.remediation,
    confidence: capped ? "low" : j.confidence,
    provenance: j.locations.length ? "source_inspection" : "ai_inference",
    missingOrgEvidence: missing,
  };
}

function reviewFinding(framework, control, gaps) {
  const why = ["No scanner rule matched and no agent judgment was given for this control."];
  if (gaps.length) why.push(`Scanner coverage is incomplete: ${gaps.map(gapReason).join("; ")}.`);
  return {
    id: `F-${control.id}-review`,
    framework, controlId: control.id, title: `${control.title}: needs review`,
    severity: control.defaultSeverity, status: "unknown",
    evidence: [], evidenceIds: [],
    explanation: why.join(" "),
    recommendation: needsReview(control),
    confidence: "low", provenance: "ai_inference",
    missingOrgEvidence: control.orgEvidenceRequired ? orgDefault(control) : [],
  };
}

// scan: {evidence: Evidence[], runs: ScannerRun[]}; judgments: judgments file object or null.
// outDir / judgmentsFile, when given, may not be cited as evidence (see validateJudgments).
export function assess({ catalog, scan, judgments = null, root, outDir = null, judgmentsFile = null }) {
  const evidence = scan?.evidence ?? [];
  const runs = scan?.runs ?? [];
  if (judgments !== null) {
    const errors = validateJudgments(judgments, catalog, root, evidence, { outDir, judgmentsFile });
    if (errors.length) throw new UsageError(`invalid judgments:\n${errors.join("\n")}`);
  }
  const framework = catalog.framework;
  const evById = new Map(evidence.map((ev) => [ev.id, ev]));
  const byControl = new Map((judgments?.judgments ?? []).map((j) => [j.controlId, j]));
  const findings = [];

  for (const control of catalog.controls) {
    const j = byControl.get(control.id);
    const gaps = scannerGaps(control, runs);
    const out = [];
    const replaced = [];
    const standingFails = [];
    for (const m of matchRules(control, evidence)) {
      if (m.rule.overridable && j && j.locations.length > 0 && OVERRIDING_STATUS.includes(j.status)) {
        replaced.push(m.key);
        continue;
      }
      const f = scannerFinding(framework, control, m);
      if (f.status === "fail") standingFails.push(f.id);
      out.push(f);
    }
    if (j) out.push(agentFinding(framework, control, j, { evById, gaps, replaced, standingFails }));
    if (out.length === 0) out.push(reviewFinding(framework, control, gaps));
    findings.push(...out);
  }
  return findings;
}

// ---- CLI ----

function readJson(file, what) {
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch {
    throw new UsageError(`missing ${what}: ${file}`);
  }
  try { return JSON.parse(text); } catch (err) { throw new UsageError(`${file} is not valid JSON: ${err.message}`); }
}

function readList(file, key, validate) {
  const data = readJson(file, key);
  const list = Array.isArray(data) ? data : data?.[key];
  if (!Array.isArray(list)) throw new UsageError(`${file} must contain an array`);
  const errors = list.flatMap((x, i) => validate(x).map((err) => `${path.basename(file)} [${i}] ${err}`));
  if (errors.length) throw new UsageError(errors.slice(0, 50).join("\n"));
  return list;
}

function readJudgments(file) {
  let st;
  try { st = fs.statSync(file); } catch { throw new UsageError(`judgments file not found: ${file}`); }
  if (!st.isFile()) throw new UsageError(`judgments path is not a file: ${file}`);
  if (st.size > MAX_JUDGMENTS_BYTES) {
    throw new UsageError(`judgments file is ${st.size} bytes; the limit is ${MAX_JUDGMENTS_BYTES} bytes (2 MB)`);
  }
  return readJson(file, "judgments");
}

function sameDir(a, b) {
  try { return fs.realpathSync(a) === fs.realpathSync(b); } catch { return false; }
}

function run(values) {
  for (const k of ["framework", "out"]) if (!values[k]) throw new UsageError(`--${k} is required`);
  const catalog = loadCatalog(values.framework);
  const catErrors = validateCatalog(catalog);
  if (catErrors.length) throw new Error(`catalog ${values.framework} is invalid:\n${catErrors.slice(0, 20).join("\n")}`);
  const { out, work } = prepareOutDir(values.out, { create: false });
  for (const name of ["profile.json", "evidence.json"]) {
    if (!fs.existsSync(path.join(work, name))) {
      throw new UsageError(`no ${path.join(work, name)}; run scan.mjs with --out ${values.out} first`);
    }
  }
  const profile = readJson(path.join(work, "profile.json"), "profile");
  const profileErrors = validateProfile(profile);
  if (profileErrors.length) throw new UsageError(profileErrors.map((err) => `profile.json ${err}`).join("\n"));
  const root = path.resolve(values.root ?? profile.root);
  let isDir = false;
  try { isDir = fs.statSync(root).isDirectory(); } catch { /* reported below */ }
  if (!isDir) throw new UsageError(`${values.root ? "--root" : "the scanned root in profile.json"} is not a directory: ${root}`);
  if (values.root && !sameDir(profile.root, root)) {
    throw new UsageError(`--root ${root} is not the scanned root ${profile.root} (from profile.json); omit --root or pass the scanned root`);
  }
  const evidence = readList(path.join(work, "evidence.json"), "evidence", validateEvidence);
  const runs = readList(path.join(work, "runs.json"), "runs", validateScannerRun);

  const judgments = values.judgments ? readJudgments(values.judgments) : null;
  if (judgments !== null) {
    const errors = validateJudgments(judgments, catalog, root, evidence, { outDir: out, judgmentsFile: values.judgments });
    if (errors.length) {
      throw new UsageError(`${errors.length} problem(s) in ${values.judgments}:\n${errors.join("\n")}\n` +
        "Fix the judgments file and rerun assess.mjs.");
    }
  }

  const findings = assess({
    catalog, scan: { evidence, runs }, judgments, root, outDir: out, judgmentsFile: values.judgments ?? null,
  });
  const invalid = findings.flatMap((f) => validateFinding(f).map((err) => `${f.id}: ${err}`));
  if (invalid.length) throw new Error(`produced invalid findings:\n${invalid.join("\n")}`);
  const file = writeFileSafe(work, `findings.${catalog.framework}.json`, JSON.stringify(findings, null, 2) + "\n");

  const counts = {};
  for (const f of findings) counts[f.status] = (counts[f.status] ?? 0) + 1;
  console.log(`${findings.length} findings for ${catalog.controls.length} ${catalog.framework} controls ` +
    `(${Object.entries(counts).map(([s, n]) => `${s} ${n}`).join(", ")})`);
  console.log(`Wrote ${file}`);
}

export function main(argv) {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      options: { framework: { type: "string" }, root: { type: "string" }, out: { type: "string" }, judgments: { type: "string" } },
    }));
  } catch (err) {
    console.error(`${err.message}; valid options: --framework, --root, --out, --judgments\n${USAGE}`);
    return 2;
  }
  try {
    run(values);
    return 0;
  } catch (err) {
    if (err instanceof UsageError || err instanceof OutDirError) {
      console.error(`${err.message}\n${USAGE}`);
      return 2;
    }
    console.error(`internal error: ${err?.stack ?? err}`);
    return 3;
  }
}

if (isMain(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
